import argparse
import gzip
import re
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from importlib.metadata import PackageNotFoundError, version
from urllib.parse import quote, quote_plus

from liblore import LibloreError, LoreNode, RemoteError
from liblore.utils import (
    clean_header,
    get_clean_msgid,
    msg_get_date,
    msg_get_payload,
    msg_get_subject,
    split_and_dedupe,
)
from pyvulnerabilitylookup import PyVulnerabilityLookup

from loresight import config
from loresight.monitoring import (
    get_last_poll,
    heartbeat,
    is_seen,
    log,
    mark_seen,
    set_last_poll,
)

# Define the vulnerability pattern
vulnerability_pattern = re.compile(
    r"\b(CVE-\d{4}-\d{4,})\b"  # CVE pattern
    r"|\b(GHSA-[a-zA-Z0-9]{4}-[a-zA-Z0-9]{4}-[a-zA-Z0-9]{4})\b"  # GHSA pattern
    r"|\b(PYSEC-\d{4}-\d{2,5})\b"  # PYSEC pattern
    r"|\b(GSD-\d{4}-\d{4,5})\b"  # GSD pattern
    r"|\b(wid-sec-w-\d{4}-\d{4})\b"  # CERT-Bund pattern
    r"|\b(cisco-sa-\d{8}-[a-zA-Z0-9]+)\b"  # CISCO pattern
    r"|\b(RHSA-\d{4}:\d{4})\b",  # RedHat pattern
    re.IGNORECASE,
)

# Appended to the content of a sighting when the message was cut, so that a
# consumer (e.g. an LLM on the Vulnerability-Lookup side) knows it is incomplete
# and how much of it is missing.
TRUNCATION_MARKER = "\n\n[truncated: {shown} of {total} characters shown]"


def get_version() -> str:
    try:
        return version("LoreSight")
    except PackageNotFoundError:
        return "dev"


def normalize(vulnerability_id: str) -> str:
    """Normalizes the case of an identifier, so that the same vulnerability
    written differently in a message results in only one sighting."""
    prefix, _, rest = vulnerability_id.partition("-")
    if prefix.upper() == "CVE":
        return vulnerability_id.upper()
    if prefix.upper() == "GHSA":
        return "GHSA-" + rest.lower()
    return vulnerability_id


def extract_vulnerabilities(text: str) -> list[str]:
    """Returns the sorted list of unique vulnerability identifiers found in a text."""
    return sorted(
        {normalize("".join(match)) for match in vulnerability_pattern.findall(text)}
    )


def truncate(content: str, limit: int) -> str:
    """Returns the content cut to at most `limit` characters, ending with
    TRUNCATION_MARKER when something was removed. The marker counts toward the limit."""
    total = len(content)
    if total <= limit:
        return content
    # The marker length depends on the number of characters shown: size it for
    # the largest possible value, then fill it in with the actual one (which can
    # only make it shorter, so the result stays within the limit).
    longest = TRUNCATION_MARKER.format(shown=limit, total=total)
    shown = max(limit - len(longest), 0)
    return content[:shown] + TRUNCATION_MARKER.format(shown=shown, total=total)


def list_is_wanted(msg: EmailMessage) -> bool:
    """Applies the allow and deny lists on the List-Id header of a message."""
    list_id = clean_header(msg.get("List-Id")).lower()
    if any(item in list_id for item in config.lists_deny):
        return False
    if config.lists_allow:
        return any(item in list_id for item in config.lists_allow)
    return True


def search_mbox(node: LoreNode, query: str) -> bytes:
    """Returns the messages matching a search query, as a mbox.

    LoreNode.get_mbox_by_query() is not used here: it POSTs a "x=m" body, and
    lore.kernel.org then returns the whole thread of each matching message,
    including the old ones.
    """
    url = f"{config.lore_url}/?x=m&q={quote_plus(query)}"
    response = node.request("POST", url)
    try:
        if response.status_code == 404:
            # public-inbox answers 404 when a search has no results
            return b""
        if response.status_code != 200:
            raise RemoteError(
                f"Server returned an error: {response.status_code}",
                status_code=response.status_code,
            )
        return gzip.decompress(response.content)
    finally:
        response.close()


def fetch_messages(node: LoreNode, since: float) -> list[dict]:
    """Searches the archive for messages received since the given time (epoch)
    and returns the ones referencing vulnerabilities.

    Raises LibloreError when the archive can not be queried."""
    mbox = search_mbox(node, f"({config.lore_query}) rt:{int(since)}..")

    found = []
    for msg in split_and_dedupe(mbox):
        msgid = get_clean_msgid(msg)
        if not msgid or is_seen(msgid) or not list_is_wanted(msg):
            continue
        subject = msg_get_subject(msg)
        content = f"{subject}\n\n{msg_get_payload(msg)}"
        vulnerabilities = extract_vulnerabilities(content)
        if not vulnerabilities:
            # the search terms matched, but not a complete identifier
            continue
        found.append(
            {
                "msgid": msgid,
                "url": f"{config.lore_url}/{quote(msgid, safe='@')}/",
                "subject": subject,
                "list_id": clean_header(msg.get("List-Id")),
                "content": truncate(content, config.max_content_length),
                "vulnerabilities": vulnerabilities,
                "created_at": msg_get_date(msg) or datetime.now(timezone.utc),
            }
        )
    return found


def push_sighting_to_vulnerability_lookup(
    source, timestamp, vulnerability_ids, content
) -> bool:
    """Create sightings from a message and push them to the Vulnerability-Lookup
    instance. Returns False if at least one sighting could not be sent."""
    print("Pushing sighting to Vulnerability-Lookup…")
    success = True
    vuln_lookup = PyVulnerabilityLookup(
        config.vulnerability_lookup_base_url, token=config.vulnerability_auth_token
    )
    for vuln in vulnerability_ids:
        # Create the sighting
        sighting = {
            "type": "seen",
            "source": source,
            "vulnerability": vuln,
            "creation_timestamp": timestamp,
            "content": content,
        }

        # Post the JSON to Vulnerability-Lookup
        try:
            r = vuln_lookup.create_sighting(sighting=sighting)
            error = r.get("Error") or r.get("error")
            if error:
                # The API answers with an error (for example when the
                # authentication fails) without raising an exception.
                success = False
                print(f"Vulnerability-Lookup refused the sighting for {vuln}: {error}")
                log(
                    "error",
                    f"push_sighting_to_vulnerability_lookup: {vuln}: {error}",
                )
            elif "message" in r:
                print(r["message"])
                if "duplicate" in r["message"].lower():
                    level = "info"
                else:
                    level = "warning"
                log(level, f"push_sighting_to_vulnerability_lookup: {r['message']}")
        except Exception as e:
            success = False
            print(
                f"Error when sending POST request to the Vulnerability-Lookup server:\n{e}"
            )
            log(
                "error",
                f"Error when sending POST request to the Vulnerability-Lookup server: {e}",
            )
    return success


def poll(node: LoreNode, dry_run: bool = False) -> None:
    """Runs one poll of the archive and pushes the resulting sightings."""
    started = time.time()
    last_poll = get_last_poll()
    if last_poll is None:
        since = started - config.initial_lookback
    else:
        since = last_poll - config.poll_overlap

    try:
        messages = fetch_messages(node, since)
    except LibloreError as e:
        # The time of the last poll is not updated: the next run covers this one.
        print(f"Error when querying {config.lore_url}: {e}")
        log("error", f"Error in fetch_messages: {e}")
        return

    if not messages:
        print("No vulnerabilities found.")

    for message in messages:
        if len(message["vulnerabilities"]) > config.max_bulk_sighting:
            # we do not want messages with plenty of vulnerabilities
            log("info", "Skipping message with too many vulnerability references.")
            print(f"Skipping {message['url']}: too many vulnerability references.")
            if not dry_run:
                mark_seen(message["msgid"])
            continue
        print(f"Message: {message['url']}")
        print(f"Subject: {message['subject']}")
        print(f"List: {message['list_id']}")
        print(f"Created At: {message['created_at'].isoformat()}")
        print(f"Vulnerabilities: {', '.join(message['vulnerabilities'])}")
        print("-" * 50)

        if dry_run:
            continue
        if push_sighting_to_vulnerability_lookup(
            message["url"],
            message["created_at"],
            message["vulnerabilities"],
            message["content"],
        ):
            mark_seen(message["msgid"])

    if not dry_run:
        set_last_poll(started)


def main():
    parser = argparse.ArgumentParser(
        prog="LoreSight",
        description="Gather vulnerability sightings from a public-inbox archive.",
    )
    parser.add_argument(
        "--once", action="store_true", help="Run a single poll and exit."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print what would be sent, without pushing sightings nor saving state.",
    )
    arguments = parser.parse_args()

    with LoreNode(config.lore_url) as node:
        node.set_user_agent("LoreSight", get_version())
        while True:
            poll(node, dry_run=arguments.dry_run)
            heartbeat()
            if arguments.once:
                break
            print(f"Waiting {config.polling_interval} seconds before next run…")
            time.sleep(config.polling_interval)


if __name__ == "__main__":
    main()
