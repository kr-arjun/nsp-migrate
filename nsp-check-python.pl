#!/usr/bin/env python3
"""Find Storage Accounts that still need action for the Databricks serverless NSP migration.

Read-only. Status per account:

  NOT_MIGRATED                 legacy serverless subnet rule and no NSP association
  UNSAFE_NO_TAG                associated with an NSP whose profile has no inbound AzureDatabricksServerless rule
  UNSAFE_SECURED_BY_PERIMETER  associated, but public network access is 'Secured by perimeter'
                               (breaks serverless access to Unity Catalog external locations)
  WARN_REGION_MISMATCH         profile only allows other regions' service tags
  WARN_ENFORCED                NSP is in enforced mode (transition mode is recommended)
  WARN_PENDING                 the association is still provisioning
  INFO_RULES_INERT             legacy rules exist but have no effect (firewall default Allow, or public access Disabled)
  REVIEW_UNKNOWN_SUBNET        subnet rule looks like Databricks serverless but its subscription is not in the known list
  OK_LEFTOVER                  migrated correctly; legacy subnet rules are still present (cleanup optional)
  OK                           migrated correctly, nothing left to do
  DBFS_MANAGED                 Databricks-managed workspace storage, skipped
  UNKNOWN_ERROR                a lookup failed; the account was NOT evaluated

Exit code: 0 nothing to do (warnings do not fail), 1 action needed (NOT_MIGRATED, UNSAFE_*), 2 errors.
A failed query or lookup is never reported as "nothing to do".
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import quote


SERVERLESS_SUBNET_IDS = (
    "8453a5d5-9e9e-40c7-87a4-0ab4cc197f48",
    "31ef391b-7908-48ec-8c74-e432113b607b",
    "6c0d042c-6733-4420-a3cc-4175d0439b29",
    "23a8c420-c354-43f9-91f5-59d08c6b3dff",
    "9d5fffc7-7640-44a1-ba2b-f77ada7731d4",
    "56beece1-dbc8-40ca-8520-e1d514fb2ccc",
    "653c13e3-a85b-449b-9d14-e3e9c4b0d391",
    "b96a1dc5-559f-4249-a30c-5b5a98023c45",
    "b4f59749-ad17-4573-95ef-cc4c63a45bdf",
    "d31d7397-093d-4cc4-abd6-28b426c0c882",
    "d4a2f931-8db7-49ba-a9ea-18016369fbcb",
    "60baf026-ba3d-4d3d-a247-83c4e16439b7",
    "41a3b376-d525-4439-bd68-0d601a09e702",
    "6e628db8-cfec-4cd9-9b3c-789331b89103",
    "c10cf0cd-8008-4327-9402-46aa2337a1c9",
    "87ff4ec0-9212-4ce0-880d-1b479c031b8e",
)

TAG_PREFIX = "AzureDatabricksServerless"
# Databricks serverless subnets from a subscription that is not in SERVERLESS_SUBNET_IDS
# (resource group prod-<region>-snp-... or a kaas-vnet). Reported for review, never changed.
SUSPECT_PATTERN = r"(?i)/resourcegroups/prod-[^/]*-snp-|/virtualnetworks/kaas-vnet/"
STORAGE_NAME_RE = re.compile(r"^[a-z0-9]{3,24}$", re.IGNORECASE)

DENY_ASSIGNMENT_API_VERSION = "2022-04-01"
STORAGE_CONFIG_API_VERSION = "2023-05-01"
LOGGER = logging.getLogger("nsp-check")

FAILING = {"NOT_MIGRATED", "UNSAFE_NO_TAG", "UNSAFE_SECURED_BY_PERIMETER"}


class AzureCliError(RuntimeError):
    """Raised when an Azure CLI command fails."""


def configure_logging() -> Path:
    timestamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    name = f"nsp-migrate-log_{timestamp}.log"
    log_path = Path(__file__).resolve().parent / name
    try:
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
    except OSError:
        # The script directory may be read-only (for example an installed copy).
        log_path = Path(tempfile.gettempdir()) / name
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
    LOGGER.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    console = logging.StreamHandler()
    console.setFormatter(formatter)
    file_handler.setFormatter(formatter)
    LOGGER.addHandler(console)
    LOGGER.addHandler(file_handler)
    return log_path


def run_az(
    *arguments: str,
    subscription: str | None = None,
    json_output: bool = True,
    retries: int = 2,
):
    command = [
        "az", *arguments, "--only-show-errors",
        "--output", "json" if json_output else "none",
    ]
    if subscription:
        command.extend(["--subscription", subscription])
    for attempt in range(retries + 1):
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if not result.returncode:
            break
        detail = result.stderr.strip() or result.stdout.strip()
        transient = any(
            marker in detail
            for marker in (
                "429", "TooManyRequests", "503", "ServiceUnavailable",
                "timed out", "Connection reset", "Temporary failure",
            )
        )
        if transient and attempt < retries:
            time.sleep(2 * (attempt + 1))
            continue
        raise AzureCliError(
            f"Azure CLI command failed ({' '.join(command[:3])}): {detail}"
        )
    if not json_output or not result.stdout.strip():
        return None
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AzureCliError(
            f"Azure CLI returned invalid JSON for {' '.join(command[:3])}: "
            f"{error}"
        ) from error


def ensure_cli_prerequisites(subscription: str) -> None:
    if shutil.which("az") is None:
        raise AzureCliError(
            "Azure CLI ('az') was not found. Install Azure CLI and sign in first."
        )
    run_az("account", "show", subscription=subscription)
    run_az("extension", "show", "--name", "resource-graph")


def arm_list(url: str, subscription: str) -> list[dict]:
    records = []
    while url:
        response = run_az(
            "rest", "--method", "get", "--url", url,
            subscription=subscription,
        )
        if not isinstance(response, dict):
            raise AzureCliError("Azure Resource Manager returned an invalid list response.")
        records.extend(response.get("value", []))
        url = response.get("nextLink", "")
    return records


def parse_storage_names(raw_names: list[str] | None) -> list[str]:
    if not raw_names:
        return []
    names = [
        name.strip()
        for value in raw_names
        for name in value.split(",")
        if name.strip()
    ]
    for name in names:
        if not STORAGE_NAME_RE.match(name):
            raise ValueError(f"'{name}' is not a valid storage account name.")
    return names


def build_storage_query(storage_names: list[str]) -> str:
    """One row per legacy subnet rule on accounts that carry a Databricks serverless rule."""
    subnet_ids = ", ".join(f'"{item}"' for item in SERVERLESS_SUBNET_IDS)
    query = (
        "resources "
        "| where type =~ 'microsoft.storage/storageaccounts' "
    )
    if storage_names:
        names = ", ".join(
            "'" + name.replace("'", "''") + "'" for name in storage_names
        )
        query += f"| where name in~ ({names}) "
    query += (
        "| where array_length(properties.networkAcls.virtualNetworkRules) > 0 "
        "| mv-expand vnr = properties.networkAcls.virtualNetworkRules "
        "| extend ruleId = tostring(vnr.id) "
        f"| extend isKnown = ruleId has_any (dynamic([{subnet_ids}])), "
        f"isSuspect = ruleId matches regex '{SUSPECT_PATTERN}' "
        "| where isKnown or isSuspect "
        "| project id, name, location, resourceGroup, isKnown, isSuspect, "
        "publicAccess = tostring(properties.publicNetworkAccess), "
        "defaultAction = tostring(properties.networkAcls.defaultAction), "
        "pe = array_length(properties.privateEndpointConnections)"
    )
    return query


def query_resource_graph(query: str, subscription: str) -> list[dict]:
    results = []
    skip_token = None
    while True:
        arguments = [
            "graph", "query", "--graph-query", query,
            "--subscriptions", subscription, "--first", "1000",
        ]
        if skip_token:
            arguments.extend(["--skip-token", skip_token])
        page = run_az(*arguments, subscription=subscription)
        if not isinstance(page, dict):
            raise AzureCliError("Azure Resource Graph returned an invalid query response.")
        results.extend(page.get("data", []))
        # Azure CLI returns the continuation token as 'skip_token'.
        skip_token = (
            page.get("skip_token") or page.get("$skipToken") or page.get("skipToken")
        )
        if not skip_token:
            return results


def group_accounts(rows: list[dict]) -> list[dict]:
    """Collapse the per-rule rows into one record per storage account."""
    accounts: dict[str, dict] = {}
    for row in rows:
        account = accounts.setdefault(
            row["id"].lower(),
            {
                "id": row["id"], "name": row["name"],
                "location": row.get("location") or "",
                "resourceGroup": row.get("resourceGroup") or "",
                "publicAccess": row.get("publicAccess") or "",
                "defaultAction": row.get("defaultAction") or "",
                "pe": row.get("pe") or 0,
                "known": 0, "suspect": 0,
            },
        )
        if row.get("isKnown"):
            account["known"] += 1
        elif row.get("isSuspect"):
            account["suspect"] += 1
    return sorted(accounts.values(), key=lambda item: item["name"])


def has_deny_assignment(resource_id: str, subscription: str) -> bool:
    url = (
        f"{resource_id}/providers/Microsoft.Authorization/denyAssignments"
        f"?api-version={DENY_ASSIGNMENT_API_VERSION}"
        f"&$filter={quote('atScope()')}"
    )
    return bool(arm_list(url, subscription))


def get_nsp_configurations(resource_id: str, subscription: str) -> list[dict]:
    """NSP associations of a storage account, with the inbound service tags of each profile."""
    url = (
        f"{resource_id}/networkSecurityPerimeterConfigurations"
        f"?api-version={STORAGE_CONFIG_API_VERSION}"
    )
    configurations = []
    for item in arm_list(url, subscription):
        properties = item.get("properties") or {}
        profile = properties.get("profile") or {}
        tags = set()
        for rule in profile.get("accessRules") or []:
            rule_properties = rule.get("properties") or {}
            if str(rule_properties.get("direction", "")).lower() == "inbound":
                tags.update(rule_properties.get("serviceTags") or [])
        perimeter_id = (properties.get("networkSecurityPerimeter") or {}).get("id", "")
        configurations.append({
            "nsp": perimeter_id.split("/")[-1],
            "profile": profile.get("name", ""),
            "mode": (properties.get("resourceAssociation") or {}).get("accessMode", ""),
            "state": properties.get("provisioningState", ""),
            "tags": sorted(tag for tag in tags if tag.lower().startswith(TAG_PREFIX.lower())),
        })
    return configurations


def classify(account: dict, configurations: list[dict], is_dbfs: bool) -> tuple[str, str]:
    """Return (status, note) from already-gathered facts. Pure function."""
    known = account["known"]
    if is_dbfs:
        return "DBFS_MANAGED", "Databricks-managed workspace storage; Databricks owns its firewall"
    if not configurations:
        if account["publicAccess"] == "Disabled":
            return "INFO_RULES_INERT", (
                "public network access is Disabled (Private Link only); subnet rules have no effect"
            )
        if account["defaultAction"].lower() == "allow":
            return "INFO_RULES_INERT", "firewall default action is Allow; subnet rules have no effect"
        if known:
            return "NOT_MIGRATED", "no NSP association"
        return "REVIEW_UNKNOWN_SUBNET", (
            "subnet looks like Databricks serverless but its subscription is not in the known "
            "list; confirm with Databricks before removing"
        )

    configuration = configurations[0]
    note = (
        f"NSP '{configuration['nsp']}' profile '{configuration['profile']}' "
        f"mode {configuration['mode'] or '-'}"
    )
    if len(configurations) > 1:
        note += f" ({len(configurations)} configurations returned; evaluating the first)"
    if account["publicAccess"] == "SecuredByPerimeter":
        return "UNSAFE_SECURED_BY_PERIMETER", (
            note + "; public access is 'Secured by perimeter', which breaks serverless access "
            "to Unity Catalog external locations"
        )
    tags = [tag.lower() for tag in configuration["tags"]]
    if not tags:
        return "UNSAFE_NO_TAG", note + "; the profile has no inbound AzureDatabricksServerless rule"
    location = account["location"].lower().replace(" ", "")
    if TAG_PREFIX.lower() not in tags and f"{TAG_PREFIX.lower()}.{location}" not in tags:
        return "WARN_REGION_MISMATCH", (
            note + f"; tags {configuration['tags']} do not cover '{account['location']}'"
        )
    if configuration["mode"].lower() == "enforced":
        note += "; Databricks recommends transition mode (enforced mode blocks every service not onboarded to the NSP)"
        if known:
            note += (
                "; legacy subnet rules are still present and are bypassed in enforced mode, so "
                "classic compute or service-endpoint traffic that relies on them stops working"
            )
        return "WARN_ENFORCED", note
    if configuration["state"] and configuration["state"].lower() != "succeeded":
        return "WARN_PENDING", note + f"; provisioning state {configuration['state']}"
    return ("OK_LEFTOVER" if known else "OK"), note


def private_endpoint_connections(
    account_name: str, subscription: str
) -> list[dict]:
    escaped_name = account_name.replace("'", "''")
    query = (
        "resources "
        "| where type =~ 'microsoft.storage/storageaccounts' "
        f"| where name =~ '{escaped_name}' "
        "| where array_length(properties.privateEndpointConnections) > 0 "
        "| mv-expand connections = properties.privateEndpointConnections "
        "| project "
        "StorageAccountName = name, "
        "ResourceGroup = resourceGroup, "
        "PrivateEndpointId = tostring(connections.properties.privateEndpoint.id), "
        "Status = tostring(connections.properties.privateLinkServiceConnectionState.status), "
        "GroupId = tostring(connections.properties.groupId)"
    )
    return query_resource_graph(query, subscription)


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Report Storage Accounts with Databricks serverless VNet rules "
            "and whether they are correctly migrated to an NSP (read-only)."
        )
    )
    parser.add_argument("--subscription-id", "--Subscription_Id", required=True)
    parser.add_argument(
        "--storage-account-names", "--Storage_Account_Names",
        nargs="+",
        help="Optional account names; comma-separated values are also accepted.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = create_parser().parse_args(argv)
    log_path = configure_logging()
    LOGGER.info("Logging to %s", log_path)
    LOGGER.info("Using Azure subscription '%s'.", args.subscription_id)
    try:
        ensure_cli_prerequisites(args.subscription_id)
        storage_names = parse_storage_names(args.storage_account_names)
        if storage_names:
            LOGGER.info("Filtering for specified Storage Accounts: %s", storage_names)
        else:
            LOGGER.info(
                "No specific Storage Accounts provided; querying accounts with "
                "Databricks serverless VNet ACLs."
            )

        accounts = group_accounts(
            query_resource_graph(build_storage_query(storage_names), args.subscription_id)
        )
        if not accounts:
            LOGGER.info("No Storage Accounts with Databricks serverless subnet rules were found.")
            return 0

        report = []
        for account in accounts:
            LOGGER.info(
                "Evaluating Storage Account '%s' in location '%s'.",
                account["name"], account["location"],
            )
            try:
                is_dbfs = has_deny_assignment(account["id"], args.subscription_id)
                configurations = (
                    [] if is_dbfs
                    else get_nsp_configurations(account["id"], args.subscription_id)
                )
                status, note = classify(account, configurations, is_dbfs)
            except AzureCliError as error:
                status, note = "UNKNOWN_ERROR", f"lookup failed, account NOT evaluated: {error}"
            if account["pe"] and (status in FAILING or status in ("OK_LEFTOVER", "WARN_REGION_MISMATCH")):
                note += (
                    f"; has {account['pe']} private endpoint connection(s): confirm they are "
                    "meant for Databricks traffic"
                )
            if account["suspect"] and status != "REVIEW_UNKNOWN_SUBNET":
                note += (
                    f"; {account['suspect']} unlisted Databricks-looking subnet rule(s) "
                    "kept for review"
                )
            report.append((account, status, note))

        LOGGER.info("Result per Storage Account:")
        for account, status, note in report:
            LOGGER.info(
                "- %s | %s | Resource Group: %s | Location: %s | %s",
                account["name"], status, account["resourceGroup"],
                account["location"], note,
            )
        for account, status, _ in report:
            if status in FAILING and account["pe"]:
                for connection in private_endpoint_connections(
                    account["name"], args.subscription_id
                ):
                    LOGGER.info(
                        "Private endpoint of '%s': %s | Status: %s | Group ID: %s",
                        account["name"],
                        connection.get("PrivateEndpointId", ""),
                        connection.get("Status", ""),
                        connection.get("GroupId", ""),
                    )

        statuses = [status for _, status, _ in report]
        counts = {status: statuses.count(status) for status in sorted(set(statuses))}
        LOGGER.info("Summary: %s", counts)
        if "UNKNOWN_ERROR" in statuses:
            LOGGER.error("Some accounts could not be evaluated; rerun after fixing the errors.")
            return 2
        if FAILING & set(statuses):
            LOGGER.warning("Action needed for the accounts marked NOT_MIGRATED or UNSAFE_*.")
            return 1
        LOGGER.info("Completed evaluation of Storage Accounts for NSP association.")
        return 0
    except (AzureCliError, ValueError, KeyError) as error:
        LOGGER.error("%s", error)
        return 2


if __name__ == "__main__":
    sys.exit(main())
