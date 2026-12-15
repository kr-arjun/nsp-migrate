#!/usr/bin/env python3
"""Migrate Databricks serverless Storage Account rules to an Azure NSP.

Safety rules:
  * An account that is already in an NSP is checked, not assumed done. If its profile has no inbound
    AzureDatabricksServerless rule (or only another region's tag), or its public
    network access is 'Secured by perimeter', it is listed as manual action and left unchanged.
  * Legacy subnet rules are removed only after the association has been re-read from Azure and verified.
    A failed association removes nothing; a failed removal restores the rules already removed.
  * A failed query or lookup is an error for that account, never "nothing to do".

  * Accounts named with --storage-account-names are always evaluated and, if they are not in an NSP, associated
    (even without a legacy rule); inert rules and unlisted Databricks-looking subnets are still recognised.

Exit code: 0 nothing left to do, 1 manual action needed, 2 errors.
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
from dataclasses import dataclass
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

# Fallback only: the live AzureDatabricksServerless.* list from Azure is used when available.
AZURE_LOCATIONS = (
    "AustraliaCentral", "AustraliaCentral2", "AustraliaEast",
    "AustraliaSoutheast", "AustriaEast", "BelgiumCentral", "BrazilSouth",
    "BrazilSoutheast", "CanadaCentral", "CanadaEast", "CentralIndia",
    "CentralUS", "CentralUSEUAP", "ChileCentral", "DenmarkEast", "EastAsia",
    "EastUS", "EastUS2", "EastUS2EUAP", "EastUS3", "FranceCentral",
    "FranceSouth", "GermanyNorth", "GermanyWestCentral", "IndiaSouthCentral",
    "IndonesiaCentral", "IsraelCentral", "IsraelNorthwest", "ItalyNorth",
    "JapanEast", "JapanWest", "JioIndiaCentral", "JioIndiaWest",
    "KoreaCentral", "KoreaSouth", "MalaysiaSouth", "MalaysiaWest",
    "MexicoCentral", "NewZealandNorth", "NorthCentralUS", "NortheastUS5",
    "NorthEurope", "NorwayEast", "NorwayWest", "PolandCentral",
    "QatarCentral", "SaudiArabiaEast", "SouthAfricaNorth", "SouthAfricaWest",
    "SouthCentralUS", "SouthCentralUS2", "SoutheastAsia", "SoutheastAsia3",
    "SoutheastUS", "SoutheastUS3", "SoutheastUS5", "SouthIndia",
    "SouthwestUS", "SpainCentral", "SwedenCentral", "SwedenSouth",
    "SwitzerlandNorth", "SwitzerlandWest", "TaiwanNorth", "TaiwanNorthwest",
    "UAECentral", "UAENorth", "UKSouth", "UKWest", "WestCentralUS",
    "WestCentralUSFRE", "WestEurope", "WestIndia", "WestUS", "WestUS2",
    "WestUS3",
)

TAG_PREFIX = "AzureDatabricksServerless"
# Databricks serverless subnets from a subscription that is not in SERVERLESS_SUBNET_IDS
# (resource group prod-<region>-snp-... or a kaas-vnet). Reported for review, never changed.
SUSPECT_PATTERN = r"(?i)/resourcegroups/prod-[^/]*-snp-|/virtualnetworks/kaas-vnet/"
SUSPECT_RE = re.compile(SUSPECT_PATTERN)
STORAGE_NAME_RE = re.compile(r"^[a-z0-9]{3,24}$", re.IGNORECASE)
KNOWN_SUBSCRIPTIONS = {item.lower() for item in SERVERLESS_SUBNET_IDS}

STORAGE_CONFIG_API_VERSION = "2023-05-01"
DENY_ASSIGNMENT_API_VERSION = "2022-04-01"
NSP_API_VERSION = "2024-07-01"

LOGGER = logging.getLogger("nsp-migrate")

FAILING = {"NOT_MIGRATED", "UNSAFE_NO_TAG", "UNSAFE_SECURED_BY_PERIMETER"}
MANUAL = FAILING | {
    "WARN_REGION_MISMATCH", "WARN_PENDING", "REVIEW_UNKNOWN_SUBNET",
}


class AzureCliError(RuntimeError):
    """Raised when an Azure CLI command fails."""


@dataclass
class StorageAccount:
    name: str
    resource_id: str
    resource_group: str
    location: str
    profile_name: str
    profile_id: str
    service_tag: str
    profile_location: str
    remove_endpoints: bool
    kind: str = "migrate"  # "migrate" or "cleanup" (already migrated, leftover legacy rules)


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
    if not json_output:
        return None
    if not result.stdout.strip():
        return None
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AzureCliError(
            f"Azure CLI returned invalid JSON for {' '.join(command[:3])}: "
            f"{error}"
        ) from error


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


def resource_group_and_name(resource_id: str) -> tuple[str, str]:
    parts = resource_id.strip("/").split("/")
    try:
        provider_index = next(
            index for index, part in enumerate(parts)
            if part.lower() == "providers"
            and parts[index + 1].lower() == "microsoft.storage"
            and parts[index + 2].lower() == "storageaccounts"
        )
        resource_group = parts[provider_index - 1]
        account_name = parts[provider_index + 3]
    except (StopIteration, IndexError) as error:
        raise ValueError(f"Unexpected Storage Account resource ID: {resource_id}") from error
    return resource_group, account_name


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
    """Discovery: one row per legacy subnet rule on accounts that carry a Databricks serverless rule.

    Explicitly named accounts are always returned (the README documents that they are targeted for
    association), with account-level isKnown/isSuspect flags so they are classified the same way.
    """
    subnet_ids = ", ".join(f'"{item}"' for item in SERVERLESS_SUBNET_IDS)
    query = (
        "resources "
        "| where type =~ 'microsoft.storage/storageaccounts' "
    )
    projection = (
        "| project id, name, location, resourceGroup, isKnown, isSuspect, "
        "publicAccess = tostring(properties.publicNetworkAccess), "
        "defaultAction = tostring(properties.networkAcls.defaultAction), "
        "pe = array_length(properties.privateEndpointConnections)"
    )
    if storage_names:
        names = ", ".join(
            "'" + name.replace("'", "''") + "'" for name in storage_names
        )
        return (
            query + f"| where name in~ ({names}) "
            "| extend rulesText = tostring(properties.networkAcls.virtualNetworkRules) "
            f"| extend isKnown = rulesText has_any (dynamic([{subnet_ids}])), "
            f"isSuspect = rulesText matches regex '{SUSPECT_PATTERN}' "
            + projection
        )
    return (
        query
        + "| where array_length(properties.networkAcls.virtualNetworkRules) > 0 "
        "| mv-expand vnr = properties.networkAcls.virtualNetworkRules "
        "| extend ruleId = tostring(vnr.id) "
        f"| extend isKnown = ruleId has_any (dynamic([{subnet_ids}])), "
        f"isSuspect = ruleId matches regex '{SUSPECT_PATTERN}' "
        "| where isKnown or isSuspect "
        + projection
    )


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


def is_known_rule(rule_id: str) -> bool:
    match = re.match(r"/subscriptions/([^/]+)/", rule_id or "", re.IGNORECASE)
    return bool(match) and match.group(1).lower() in KNOWN_SUBSCRIPTIONS


def live_account(account_id: str, subscription: str) -> dict:
    """Read an account straight from ARM (no Resource Graph lag) in the same shape as group_accounts."""
    resource_group, name = resource_group_and_name(account_id)
    show = run_az(
        "storage", "account", "show", "--name", name,
        "--resource-group", resource_group, subscription=subscription,
    )
    if not isinstance(show, dict):
        raise AzureCliError(f"Could not read Storage Account '{name}'.")
    rule_set = show.get("networkRuleSet") or {}
    rule_ids = [
        item.get("virtualNetworkResourceId") or ""
        for item in rule_set.get("virtualNetworkRules") or []
    ]
    known_rules = [rule for rule in rule_ids if is_known_rule(rule)]
    return {
        "id": show.get("id") or account_id, "name": name,
        "location": show.get("location") or "",
        "resourceGroup": resource_group,
        "publicAccess": show.get("publicNetworkAccess") or "",
        "defaultAction": rule_set.get("defaultAction") or "",
        "pe": len(show.get("privateEndpointConnections") or []),
        "known": len(known_rules),
        "suspect": len([
            rule for rule in rule_ids
            if rule not in known_rules and SUSPECT_RE.search(rule)
        ]),
        "known_rules": known_rules,
    }


def has_deny_assignment(resource_id: str, subscription: str) -> bool:
    url = (
        f"{resource_id}/providers/Microsoft.Authorization/denyAssignments"
        f"?api-version={DENY_ASSIGNMENT_API_VERSION}&$filter={quote('atScope()')}"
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
        has_rules = known or account["suspect"]
        if has_rules and account["publicAccess"] == "Disabled":
            return "INFO_RULES_INERT", (
                "public network access is Disabled (Private Link only); subnet rules have no effect"
            )
        if has_rules and account["defaultAction"].lower() == "allow":
            return "INFO_RULES_INERT", "firewall default action is Allow; subnet rules have no effect"
        if known:
            return "NOT_MIGRATED", "no NSP association"
        if not has_rules:
            # Only reachable for an account named with --storage-account-names.
            return "NOT_MIGRATED", "no NSP association and no legacy Databricks rule (account named explicitly)"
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
            "to Unity Catalog external locations; set it to 'Enabled from selected networks'"
        )
    tags = [tag.lower() for tag in configuration["tags"]]
    if not tags:
        return "UNSAFE_NO_TAG", (
            note + "; the profile has no inbound AzureDatabricksServerless rule. An account can be "
            "in only one NSP: add the inbound service-tag rule to that profile"
        )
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


def resolve_region_tags(subscription: str) -> dict[str, str]:
    """Map lower-case region -> region name used in the AzureDatabricksServerless.<Region> tag."""
    try:
        names = run_az(
            "network", "list-service-tags", "--location", "eastus",
            "--query", f"values[?starts_with(name,'{TAG_PREFIX}.')].name",
            subscription=subscription,
        )
    except AzureCliError as error:
        LOGGER.warning("Could not read the live service tag list (%s); using the built-in list.", error)
        names = None
    if names:
        regions = [name.split(".", 1)[1] for name in names]
    else:
        regions = list(AZURE_LOCATIONS)
    return {region.lower(): region for region in regions}


def region_for(location: str, region_tags: dict[str, str]) -> str | None:
    """Exact match only: an unknown region never silently falls back to another tag."""
    return region_tags.get(location.lower().replace(" ", ""))


def ask(prompt: str, default: str) -> str:
    try:
        response = input(f"{prompt} [default: {default}] ").strip()
    except EOFError as error:
        raise RuntimeError("Interactive mode requires a terminal.") from error
    return response or default


def ensure_cli_prerequisites(subscription: str) -> None:
    if shutil.which("az") is None:
        raise AzureCliError(
            "Azure CLI ('az') was not found. Install Azure CLI and sign in first."
        )
    run_az("account", "show", subscription=subscription)
    for extension in ("resource-graph", "nsp"):
        run_az("extension", "show", "--name", extension)


def ensure_resource_group(resource_group: str, location: str, subscription: str):
    groups = run_az("group", "list", subscription=subscription)
    if any(group.get("name", "").lower() == resource_group.lower() for group in groups):
        LOGGER.info("Resource group '%s' already exists.", resource_group)
        return
    LOGGER.info("Creating resource group '%s' in '%s'.", resource_group, location)
    run_az(
        "group", "create", "--name", resource_group, "--location", location,
        subscription=subscription,
    )


def ensure_profile_rule(
    profile_id: str, service_tag: str, access_rule_name: str, subscription: str
) -> None:
    """Make sure the profile has the inbound service-tag rule (repairs a profile that lacks it)."""
    rules_url = f"{profile_id}/accessRules?api-version={NSP_API_VERSION}"

    def has_rule() -> bool:
        for rule in arm_list(rules_url, subscription):
            properties = rule.get("properties") or {}
            if str(properties.get("direction", "")).lower() == "inbound" and any(
                tag.lower() == service_tag.lower()
                for tag in properties.get("serviceTags") or []
            ):
                return True
        return False

    if has_rule():
        LOGGER.info("Inbound service-tag rule '%s' already exists.", service_tag)
        return
    body = {"properties": {"direction": "Inbound", "serviceTags": [service_tag]}}
    url = f"{profile_id}/accessRules/{access_rule_name}?api-version={NSP_API_VERSION}"
    LOGGER.info("Creating inbound service-tag rule '%s'.", service_tag)
    run_az(
        "rest", "--method", "put", "--url", url,
        "--body", json.dumps(body),
        subscription=subscription,
    )
    if not has_rule():
        raise AzureCliError(
            f"The inbound rule '{service_tag}' could not be read back from profile '{profile_id}'."
        )


def ensure_nsp_and_profiles(
    args: argparse.Namespace, profile_tags: dict[str, str], subscription: str
) -> str:
    """Create the NSP, one profile per location and each profile's rule. profile_tags: location -> tag."""
    ensure_resource_group(args.resource_group, args.azure_region, subscription)
    perimeters = run_az(
        "network", "perimeter", "list", "--resource-group", args.resource_group,
        subscription=subscription,
    )
    perimeter = next(
        (
            item for item in perimeters
            if item.get("name", "").lower() == args.nsp_name.lower()
        ),
        None,
    )
    if perimeter is None:
        LOGGER.info("Creating Network Security Perimeter '%s'.", args.nsp_name)
        perimeter = run_az(
            "network", "perimeter", "create", "--name", args.nsp_name,
            "--resource-group", args.resource_group, "--location",
            args.azure_region, subscription=subscription,
        )
    perimeter_id = perimeter.get("id")
    if not perimeter_id:
        raise AzureCliError("The NSP response did not contain its resource ID.")

    profiles = run_az(
        "network", "perimeter", "profile", "list",
        "--perimeter-name", args.nsp_name,
        "--resource-group", args.resource_group,
        subscription=subscription,
    )
    existing = {item.get("name", "").lower() for item in profiles}
    for location, service_tag in profile_tags.items():
        profile_name = f"{args.nsp_profile}-{location}"
        if profile_name.lower() in existing:
            LOGGER.info(
                "Network Security Perimeter Profile '%s' already exists.",
                profile_name,
            )
            profile_id = f"{perimeter_id}/profiles/{profile_name}"
        else:
            LOGGER.info("Creating Network Security Perimeter Profile '%s'.", profile_name)
            profile = run_az(
                "network", "perimeter", "profile", "create",
                "--name", profile_name,
                "--perimeter-name", args.nsp_name,
                "--resource-group", args.resource_group,
                subscription=subscription,
            )
            profile_id = profile.get("id") or f"{perimeter_id}/profiles/{profile_name}"
        access_rule_name = (
            "Allow-AzureDatabricks-Serverless"
            if location == "global"
            else f"Allow-AzureDatabricks-Serverless-{location}"
        )
        ensure_profile_rule(profile_id, service_tag, access_rule_name, subscription)
    return perimeter_id


def evaluate_account(account: dict, subscription: str) -> tuple[str, str]:
    """Live-read the NSP state of one discovered account and classify it. Raises AzureCliError."""
    is_dbfs = has_deny_assignment(account["id"], subscription)
    configurations = [] if is_dbfs else get_nsp_configurations(account["id"], subscription)
    return classify(account, configurations, is_dbfs)


def plan_associations(
    args: argparse.Namespace,
    eligible: list[tuple[dict, str, str | None, str]],
    perimeter_id: str,
) -> list[StorageAccount]:
    """eligible: (account, status, region or None, kind). Interactive mode asks per account."""
    plans = []
    for item, _status, region, kind in eligible:
        profile_location = region or "global"
        if kind == "migrate" and args.interactive and args.use_global_profile and region:
            selection = ask(
                f"For '{item['name']}', use [R]egional profile "
                f"('{region}') or [G]lobal profile",
                "R",
            ).upper()
            if selection == "G":
                profile_location = "global"
        elif kind == "migrate" and not region and not args.use_global_profile:
            continue
        elif kind == "migrate" and args.use_global_profile and not args.interactive:
            profile_location = "global"
        profile_name = f"{args.nsp_profile}-{profile_location}"
        service_tag = (
            TAG_PREFIX if profile_location == "global"
            else f"{TAG_PREFIX}.{profile_location}"
        )
        if kind == "cleanup":
            # Already associated: the existing association is used as is.
            profile_name, service_tag, profile_location = "(existing)", "(existing)", "(existing)"
        remove_endpoints = args.remove_serverless_service_endpoints
        if args.interactive:
            if kind == "migrate" and ask(
                f"Associate '{item['name']}' with NSP '{args.nsp_name}' "
                f"using profile '{profile_name}'? [Y/N]",
                "Y",
            ).upper() != "Y":
                LOGGER.info("Skipping '%s' as requested.", item["name"])
                continue
            remove_endpoints = (
                ask(
                    f"Remove Databricks serverless service endpoints from "
                    f"'{item['name']}'? [Y/N]",
                    "N",
                ).upper()
                == "Y"
            )
            if kind == "cleanup" and not remove_endpoints:
                continue
        plans.append(
            StorageAccount(
                name=item["name"],
                resource_id=item["id"],
                resource_group=item["resourceGroup"],
                location=item["location"],
                profile_name=profile_name,
                profile_id="" if kind == "cleanup" else f"{perimeter_id}/profiles/{profile_name}",
                service_tag=service_tag,
                profile_location=profile_location,
                remove_endpoints=remove_endpoints,
                kind=kind,
            )
        )
    return plans


def wait_until_safe(
    account: StorageAccount, subscription: str, timeout: int, interval: int = 10
) -> tuple[dict, str, str]:
    """Re-read the account until its NSP path is verified (OK / OK_LEFTOVER) or the timeout passes."""
    deadline = time.time() + timeout
    while True:
        facts = live_account(account.resource_id, subscription)
        status, note = classify(
            facts, get_nsp_configurations(account.resource_id, subscription), False
        )
        if status in ("OK", "OK_LEFTOVER") or time.time() >= deadline:
            return facts, status, note
        time.sleep(interval)


def remove_serverless_service_endpoints(
    args: argparse.Namespace, account: StorageAccount, subscription: str, wait: bool
) -> None:
    """Remove the known legacy subnet rules, but only after the NSP path has been verified."""
    facts, status, note = wait_until_safe(account, subscription, 0)
    if status != "OK_LEFTOVER":
        if status == "OK":
            LOGGER.info("'%s' has no legacy serverless rules left.", account.name)
            return
        raise AzureCliError(
            f"Refusing to remove rules from '{account.name}': NSP path is {status} ({note})."
        )
    if wait and args.propagation_wait_seconds:
        LOGGER.info(
            "Waiting %s s for the NSP association to propagate before removing rules.",
            args.propagation_wait_seconds,
        )
        time.sleep(args.propagation_wait_seconds)
    removed = []
    try:
        for rule_id in facts["known_rules"]:
            LOGGER.info(
                "Removing serverless service endpoint rule '%s' from '%s'.",
                rule_id, account.name,
            )
            run_az(
                "storage", "account", "network-rule", "remove",
                "--resource-group", account.resource_group,
                "--account-name", account.name,
                "--subnet", rule_id,
                subscription=subscription,
            )
            removed.append(rule_id)
        after, status, note = wait_until_safe(account, subscription, 0)
        if status != "OK" or after["known"]:
            raise AzureCliError(
                f"Post-removal check failed for '{account.name}': {status}, "
                f"{after['known']} legacy rule(s) left."
            )
    except AzureCliError:
        LOGGER.error(
            "Removal failed for '%s'; restoring %d removed rule(s).", account.name, len(removed)
        )
        for rule_id in removed:
            try:
                run_az(
                    "storage", "account", "network-rule", "add",
                    "--resource-group", account.resource_group,
                    "--account-name", account.name,
                    "--subnet", rule_id,
                    subscription=subscription,
                )
            except AzureCliError as restore_error:
                LOGGER.error("ROLLBACK FAILED for '%s' on '%s': %s", rule_id, account.name, restore_error)
        raise
    LOGGER.info("Removed %d serverless service endpoint rule(s) for '%s'.", len(removed), account.name)


def apply_account(args: argparse.Namespace, account: StorageAccount, subscription: str) -> None:
    if account.kind == "migrate":
        if get_nsp_configurations(account.resource_id, subscription):
            LOGGER.info(
                "Skipping '%s': it acquired an NSP association before processing.",
                account.name,
            )
            return
        run_az(
            "network", "perimeter", "association", "create",
            "--association-name", f"{account.name}-Assoc",
            "--perimeter-name", args.nsp_name,
            "--resource-group", args.resource_group,
            "--private-link-resource", json.dumps({"id": account.resource_id}),
            "--profile", json.dumps({"id": account.profile_id}),
            "--access-mode", "Learning",
            subscription=subscription,
        )
        _, status, note = wait_until_safe(
            account, subscription, args.verify_timeout_seconds
        )
        if status not in ("OK", "OK_LEFTOVER"):
            raise AzureCliError(
                f"Association of '{account.name}' was created but is not safe yet: "
                f"{status} ({note}). No legacy rules were removed."
            )
        LOGGER.info(
            "Associated '%s' with NSP '%s' using profile '%s' in Learning mode (verified).",
            account.name, args.nsp_name, account.profile_name,
        )
    if account.remove_endpoints:
        remove_serverless_service_endpoints(
            args, account, subscription, wait=account.kind == "migrate"
        )
    else:
        LOGGER.info("Keeping serverless service endpoints for '%s'.", account.name)


def apply_associations(
    args: argparse.Namespace, plans: list[StorageAccount], subscription: str
) -> list[str]:
    """Apply every plan; one account failing does not stop the others. Returns the error messages."""
    LOGGER.info("Summary of associations and service endpoint removals:")
    for account in plans:
        LOGGER.info(
            "Storage Account: %s | Action: %s | NSP: %s | Profile: %s | Location: %s | "
            "Service Tag: %s | Resource Group: %s | Remove Service Endpoints: %s",
            account.name, account.kind, args.nsp_name, account.profile_name,
            account.profile_location, account.service_tag,
            account.resource_group, account.remove_endpoints,
        )
    if args.dry_run_mode:
        LOGGER.info("Dry run enabled; no associations or endpoint rules will be changed.")
        return []

    errors = []
    for account in plans:
        try:
            apply_account(args, account, subscription)
        except (AzureCliError, ValueError) as error:
            LOGGER.error("%s: %s", account.name, error)
            errors.append(f"{account.name}: {error}")
    return errors


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Create an Azure Network Security Perimeter and associate eligible "
            "Databricks Storage Accounts in Learning mode."
        )
    )
    parser.add_argument("--subscription-id", "--Subscription_Id", required=True)
    parser.add_argument("--resource-group", "--Resource_Group", required=True)
    parser.add_argument("--azure-region", "--Azure_Region", required=True)
    parser.add_argument("--nsp-name", "--NSP_Name", default="databricks-nsp")
    parser.add_argument("--nsp-profile", "--NSP_Profile", default="adb-profile")
    parser.add_argument(
        "--storage-account-names", "--Storage_Account_Names",
        nargs="+",
        help="Optional account names; comma-separated values are also accepted.",
    )
    parser.add_argument(
        "--interactive", "--Interactive",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Prompt for each association (default); use --no-interactive to disable.",
    )
    parser.add_argument(
        "--remove-serverless-service-endpoints",
        "--Remove_Serverless_ServiceEndpoints",
        action="store_true",
        help=(
            "Remove the legacy Databricks serverless VNet rules after the association is verified. "
            "Also applies to accounts that were migrated earlier and still carry legacy rules."
        ),
    )
    parser.add_argument(
        "--use-global-profile", "--Use_Global_Profile",
        action="store_true",
        help=(
            "Use the global profile (service tag AzureDatabricksServerless, all regions) instead of the "
            "regional one: for every account when unattended, offered per account when interactive. "
            "Also the only option for regions that have no regional tag."
        ),
    )
    parser.add_argument(
        "--dry-run-mode", "--Dry_Run_Mode",
        action="store_true",
        help="Discover and report planned changes without modifying Azure resources.",
    )
    parser.add_argument(
        "--propagation-wait-seconds", "--Propagation_Wait_Seconds",
        type=int, default=60,
        help="Seconds to wait after the association is verified and before legacy rules are removed.",
    )
    parser.add_argument(
        "--verify-timeout-seconds", "--Verify_Timeout_Seconds",
        type=int, default=120,
        help="How long to wait for a new association to read back as safe before treating it as failed.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = create_parser().parse_args(argv)
    log_path = configure_logging()
    LOGGER.info("Logging to %s", log_path)
    LOGGER.info("Using Azure subscription '%s'.", args.subscription_id)
    try:
        ensure_cli_prerequisites(args.subscription_id)
        query = build_storage_query(parse_storage_names(args.storage_account_names))
        accounts = group_accounts(query_resource_graph(query, args.subscription_id))
        region_tags = resolve_region_tags(args.subscription_id)

        eligible: list[tuple[dict, str, str | None, str]] = []
        manual: list[str] = []
        warnings: list[str] = []
        errors: list[str] = []
        for account in accounts:
            name, location = account["name"], account["location"]
            LOGGER.info("Evaluating Storage Account '%s' in '%s'.", name, location)
            try:
                status, note = evaluate_account(account, args.subscription_id)
            except AzureCliError as error:
                LOGGER.error("Lookup failed for '%s'; account NOT evaluated: %s", name, error)
                errors.append(f"{name}: lookup failed: {error}")
                continue
            extra = ""
            if account["suspect"] and status != "REVIEW_UNKNOWN_SUBNET":
                extra = (
                    f"; {account['suspect']} unlisted Databricks-looking subnet rule(s) "
                    "kept for review"
                )
            LOGGER.info("  %s: %s%s", status, note, extra)
            if status == "NOT_MIGRATED":
                region = region_for(location, region_tags)
                if region is None and not args.use_global_profile:
                    manual.append(
                        f"{name}: no {TAG_PREFIX} tag exists for region '{location}'; "
                        "use private endpoints or rerun with --use-global-profile"
                    )
                    continue
                if account["pe"]:
                    LOGGER.warning(
                        "Storage Account '%s' has private endpoint connections. Manual review of "
                        "its private endpoints and resource firewall is strongly recommended.",
                        name,
                    )
                eligible.append((account, status, region, "migrate"))
            elif status == "OK_LEFTOVER":
                if args.remove_serverless_service_endpoints:
                    eligible.append((account, status, None, "cleanup"))
            elif status == "WARN_ENFORCED":
                # Valid configuration (Databricks traffic matches the NSP rule); reported, not a failure.
                warnings.append(f"{name}: {note}")
            elif status in MANUAL:
                manual.append(f"{name}: {status}: {note}")

        LOGGER.info("Found %d Storage Account(s) to act on.", len(eligible))
        for account, _, _, kind in eligible:
            LOGGER.info(
                "- %s | %s | Resource Group: %s | Location: %s",
                account["name"], kind, account["resourceGroup"], account["location"],
            )

        apply_errors: list[str] = []
        if eligible:
            if args.interactive and ask(
                "Continue migrating the identified Storage Accounts? [Y/N]", "Y"
            ).upper() != "Y":
                LOGGER.info("Exiting as requested.")
                return 0
            planned_tags = {}
            for account, _, region, kind in eligible:
                if kind != "migrate":
                    continue
                use_region = region and not (args.use_global_profile and not args.interactive)
                planned_tags[region if use_region else "global"] = (
                    f"{TAG_PREFIX}.{region}" if use_region else TAG_PREFIX
                )
            if args.interactive and args.use_global_profile:
                planned_tags.setdefault("global", TAG_PREFIX)
            if args.dry_run_mode:
                LOGGER.info(
                    "Dry run enabled; skipping creation of resource group, NSP, and profiles."
                )
                perimeter_id = (
                    f"/subscriptions/{args.subscription_id}/resourceGroups/"
                    f"{args.resource_group}/providers/Microsoft.Network/"
                    f"networkSecurityPerimeters/{args.nsp_name}"
                )
            elif planned_tags:
                perimeter_id = ensure_nsp_and_profiles(
                    args, planned_tags, args.subscription_id
                )
            else:
                perimeter_id = (
                    f"/subscriptions/{args.subscription_id}/resourceGroups/"
                    f"{args.resource_group}/providers/Microsoft.Network/"
                    f"networkSecurityPerimeters/{args.nsp_name}"
                )
            plans = plan_associations(args, eligible, perimeter_id)
            apply_errors = apply_associations(args, plans, args.subscription_id)
        else:
            LOGGER.info("No Storage Account needs an association or a rule removal.")

        errors.extend(apply_errors)
        if warnings:
            LOGGER.warning("Warnings (no action required, nothing was changed on these accounts):")
            for item in warnings:
                LOGGER.warning("- %s", item)
        if manual:
            LOGGER.warning("Manual action needed (nothing was changed on these accounts):")
            for item in manual:
                LOGGER.warning("- %s", item)
        if errors:
            LOGGER.error("Errors:")
            for item in errors:
                LOGGER.error("- %s", item)
            return 2
        return 1 if manual else 0
    except (AzureCliError, RuntimeError, ValueError, KeyError) as error:
        LOGGER.error("%s", error)
        return 2


if __name__ == "__main__":
    sys.exit(main())
