# public-inbox endpoint. "/all" searches every list hosted on lore.kernel.org
# and de-duplicates cross-posted messages.
lore_url = "https://lore.kernel.org/all"

# Xapian search terms used to pre-filter messages on the server.
# The received-time range (rt:) is appended automatically.
# See https://lore.kernel.org/all/_/text/help/
lore_query = "CVE OR GHSA"

# Seconds between two polls
polling_interval = 300

# How far back (in seconds) the very first poll looks
initial_lookback = 3600

# Seconds of overlap between two consecutive polls, to not miss messages
# indexed late by the server
poll_overlap = 600

# Mailing list filtering, matched against the List-Id header (substring,
# case-insensitive). If lists_allow is not empty, only those lists are kept.
lists_allow: list[str] = []
# Example: ["openembedded-core.lists.openembedded.org", "buildroot.buildroot.org"]
lists_deny: list[str] = []

# For PyVulnerabilityLookup
vulnerability_lookup_base_url = "http://127.0.0.1:5000/"
vulnerability_auth_token = ""

# Maximum number of sightings to create from a single message
max_bulk_sighting = 10

# Maximum number of characters of a message kept as content of a sighting.
# Longer messages are cut and end with a marker such as
# "[truncated: 4955 of 18342 characters shown]" (included in this limit).
max_content_length = 5000

# Hearbeat mechanism. Valkey is also used to remember the time of the last poll
# and the messages already processed across restarts.
heartbeat_enabled = True
valkey_host = "127.0.0.1"
valkey_port = 10002
expiration_period = 3600
