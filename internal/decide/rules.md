# Review rules (draft 12)

Labels: customer = send to the customer; internal = keep for Nethesis;
dismiss = nobody needs to act. Rules are checked in order; the first that
matches wins. When none matches: dismiss.

## General rules (checked first)

G1. Security findings go to the customer: attacks, login attempts, probes
    and scans, blocked or not, and successful root SSH logins (C7).
    Exceptions: Dovecot master-user logins (D5) and TLS failures on
    incoming mail (D15) are dismissed.
G2. Development problems the customer cannot act on are internal: bugs in
    our code, problems in the configuration we ship, our own plumbing and
    infrastructure (I1-I5). A program describing its own internals without
    reporting an error, or warning about something that does not change
    how it behaves, is not a problem: D14. Exceptions: failing Mattermost
    searches (D2), media-stream reports from rtpengine (D21), Asterisk
    assertions (D22), Loki queries too large for Loki (D24) and podman
    scopes whose process already exited (D25) are dismissed.
G3. Configuration errors the administrator can fix go to the customer
    (C4, C6).
G4. Temporary faults are never sent to the customer. A single request that
    timed out, a dropped connection or a service that failed while stopping
    is dismissed (D7, D13), even between our own components. One of our
    components that is down or keeps refusing connections is internal (I4).
    Exception: every rclone-gateway error is internal (I2), timeouts and
    dropped connections included.

## Send to the customer

C1. The machine itself is in trouble: a crash with a core dump (any process,
    internal helpers such as BusyBox included), the core-dump handler itself
    timing out, a kernel soft lockup or hung task, out of memory.
C2. A feature the customer configured or relies on stopped: host or module
    updates failed, subscription check failed, PhoneHome failed, a backup or
    a scheduled job of a customer feature failed to start (backup timers, CDR
    cleanup, calendar sync, phonebook sync); a phonebook source the
    administrator configured that cannot be reached (source "custom_N"
    connection failed).
C3. Someone is trying to log in or probing: SSH probing or brute force
    (including malformed SSH handshakes), SMTP AUTH failures, SIP
    authentication failures, repeated failed logins to NethVoice, Nextcloud
    or the NethSecurity controller, web scanners asking for paths that do
    not exist, non-SMTP traffic on the mail port, SIP scanners (including
    those already blocked by the proxy).
C4. Configuration the administrator must fix: FreePBX notifications
    XTNCONFLICT (conflicting extensions), BADDEST (bad destinations), fax
    users without email; any setting, user or association that points to a
    user, extension, queue or profile that does not exist; an AI provider
    rejecting the API key the administrator entered (invalid key, no
    credit left) in NethVoice or WebTop.
C5. A user's mail data or mail rules are broken: corrupted mailbox cache,
    a user's own Sieve script failing, Dovecot out of memory.
C6. A setting the administrator left empty that disables a feature (e.g. the
    MaxMind licence on the controller).
C7. Successful root SSH logins.

## Keep internal

I1. A bug in our code: ReferenceError, TypeError, panic, unhandled
    exception, parser error, PHP warning, in NethVoice/NethCTI, the
    middleware, Webtop, FreePBX/Tancredi glue or Mattermost; every error or
    warning from Webtop's Smack XMPP chat library (e.g. "[Smack Cached
    Executor] Roster not loaded while processing Presence Stanza").
    (Failing Mattermost searches: D2.)
I2. Our infrastructure: the rclone backup gateway (every rclone-gateway
    error: uploads failing or interrupted, timeouts, names that do not
    resolve, dropped connections, servers down), the Falconieri RPS
    gateway (unexpected or empty responses), the cluster task queue
    (Redis), monitoring/Prometheus/alert delivery, Loki queries made by our
    collector. (A Loki query that timed out: D13; one too large for Loki:
    D24.)
I3. The NethVoice proxy failing in itself: kamailio or rtpengine not
    starting. (Redis or rtpengine lost while they restart: D7. Parse, TLS,
    connection and dispatcher errors caused by outside traffic: D10.
    Codec, transcoding and SRTP reports about the calls' media: D21.)
I4. Our own plumbing failing: the satellite database and transcription
    (MQTT, helper missing, deadlock), the satellite AI pipeline failing at
    the AI provider because of the model or request we send (model
    deprecated or not found), report and queue-statistic jobs (a
    timer that fails to start while FreePBX restarts: D7),
    broken or disabled FreePBX modules, default ARI credentials, sound-file
    conflicts, a product logging personal data or passwords; one of our
    components down or refusing connections (Asterisk not connected, the
    FreePBX database refusing connections, the CTI backend unreachable,
    rclone gateway servers down). A request that timed out is not one of
    these: D13.
I5. Capacity limits in a product we ship: Apache MaxRequestWorkers, PHP-FPM
    pool busy, database "too many connections", database buffer pool too
    small, NethVoice push notifications dropped because too many
    deliveries are in flight. A request that timed out is not one of
    these: D13.
I6. Deprecated functions or syntax in the configuration we ship (e.g.
    Traefik rules).

## Dismiss

D1. Third parties' problems: remote senders' SPF/DKIM/DNS, rspamd DNS or
    Redis lookups, client hostnames that do not resolve, malware rejected,
    suspicious or phished URLs rspamd found in a message it was filtering.
D2. Normal user actions failing: a call hangup, transfer, pickup, parking,
    queue action or presence change (e.g. "setting presence "voicemail"")
    failing; authorization or capability denied to a user
    (a call from an extension the user does not own); a Nextcloud or
    OnlyOffice file action failing (an upload interrupted, a move refused,
    also when the database reports a duplicate file-cache entry, a notice
    while opening a shared link); a Mattermost
    search failing on what the user typed (PostgreSQL "syntax error in
    tsquery"); a NethCTI request refused because its parameters are wrong
    ("wrong parameters").
D3. Expected setup noise: domain binding warnings, "trust" authentication at
    initdb, Apache ServerName, outdated TimescaleDB, deprecated functions or
    syntax outside our shipped configuration, empty FreePBX profile/operator
    config, HTTP/2 inactive, module signature checking disabled, "not
    running as root" firewall warnings, [DEV] debug lines in the proxy,
    Redis "Memory overcommit must be enabled" (a host kernel setting),
    rspamd action override notices ("action ... has been already
    registered with priority", "action ... has no threshold being set").
D4. Phone provisioning requests for unknown models (patterns.d template not
    found).
D5. Dovecot master-user (impersonated) logins, whether they succeed or
    fail: this is support access, not an attack.
D6. Aborted MariaDB connections, CTI socket resets, listener-leak warnings.
D7. A service that failed while stopping or will be restarted: a single
    generic "X.service: Failed with result 'exit-code'" line, or a process
    killed by systemd at stop; the NethVoice proxy losing Redis or
    rtpengine for a moment while they restart (ndb_redis "Unable to
    reconnect", rtpengine "no available proxies", "proxy did not respond
    to ping"); a NethVoice timer failing to start while FreePBX restarts
    ("Reset scheduled NethVoice queue statistics", "Retry and delete
    failed satellite transcriptions recording"). "Generate reports"
    failing to start stays I4.
D8. Dovecot authentication errors "auth: Error: plain(...): user ... found
    from any userdbs".
D9. Steps skipped with "fork/exec ... permission denied" during an action.
D10. NethVoice proxy (kamailio) errors caused by outside traffic, broken
    phones or the normal life of a call: malformed SIP messages or
    headers, TLS handshake errors and full TLS write buffers, connection
    errors (reset, refused, no route, timeout, branch limit), SIP hostnames
    that do not resolve, dialogs not found, topos warnings about record
    routing, failures to store a dialog record, dispatcher failures
    ("DISPATCHER_FAILURE", "no further destinations to set", "timeout
    with no reply": a phone gone offline or NethVoice not answering),
    protocol/port mismatch warnings ("get_send_socket2(): protocol/port
    mismatch (forced tls:..., to udp:...)"), and sends to a transport the
    proxy does not listen on ("msg_send_buffer(): unknown proto", even at
    CRITICAL). Exception: a SIP header
    carrying an attack payload, such as SQL injection (OR '1'='1'), is an
    attack (G1, C3).
D13. Requests that timed out, even between our own components: backend or
    upstream timeouts, preview or conversion timeouts, module metrics
    exports, history fetches ("context deadline exceeded"), every Loki
    query that timed out, whoever made it, and kamailio routes that were
    slow but finished ("execution took too long").
D14. Internal details that do not explicitly report an error: a program
    describing its own state, configuration or internal steps, even at
    error priority, when the message itself does not say that something
    failed or is wrong (e.g. rspamd "map has no urls to be loaded: empty
    list", NethCTI "getting sha1 password of freepbx admin user"); runtime warnings that do not change how the program behaves
    (e.g. unbound "so-sndbuf ... was not granted").
D15. TLS failures on incoming mail: Postfix or rspamd failing to set up
    TLS with a remote host while handling incoming mail (no shared cipher
    or signature algorithm, unsupported protocol version, handshake
    aborted, "TLS library problem"). The remote side is a spammer or a
    broken sender: not a probe (G1, C3) and nothing the administrator can
    fix. SMTP AUTH failures stay C3.
D17. Warnings at priority 4 (<4>) or lower that the administrator can do
    nothing about, such as kernel or storage-driver notices (e.g. VDO
    "kvdo0:reader: Page ... invalidated after read"). C1 still wins: a
    crash, soft lockup, hung task or out of memory goes to the customer
    whatever its priority.
D19. Transient rspamd errors that pass on their own, such as lost
    heartbeats from a worker ("rspamd_main_heartbeat_cb: lost ... heartbeat
    from worker type hs_helper"), a neural network skipping a training
    round ("cannot learn ... locked for learning").
D20. A program falling back to a default because an optional setting is
    not set ("SATELLITE_PGSQL_HOST not set; defaulting to ..."), when
    nothing says the default failed. A setting left empty that turns a
    feature off is still C6.
D21. Media-stream reports from rtpengine: they describe the calls' own
    audio, from phones and trunks, not a fault of the proxy. "SRTP/SRTCP
    output wanted, but no crypto suite was negotiated", "Failed to parse
    a=crypto attribute", SRTP/SRTCP packets that fail authentication or
    are too short, RTP packets with an unknown payload type, "Too many
    packets in UDP receive queue", "no codec handler present", "List of
    codecs empty".
D22. Asterisk's own assertions ("FRACK!, Failed assertion Excessive
    refcount ... in sorcery_config_retrieve_id"): an Asterisk bug, fixed
    by an Asterisk release, not by us.
D23. Credentials or tokens that expire and are renewed on their own
    (NethCTI "wrong nullCallPeriod from nethvoice report: Token is
    expired").
D24. Loki queries too large for Loki's own limits: gRPC "received message
    larger than max" (ResourceExhausted), and the dropped scheduler or
    frontend connections ("EOF") that come with it.
D25. systemd failing to start a podman scope because its process already
    exited ("Failed to add PIDs to scope's control group: No such
    process", result 'resources'): a short-lived exec or healthcheck
    racing systemd, nothing failed.
D26. A phone that does not answer NethCTI's request to reload its
    configuration ("error sending HTTP POST req to reload config of
    physical phone"): the phone is off, unplugged or refuses the request.
D27. Satellite failing to read a variable of a call that already ended or
    was never answered ("ARI variable request failed ... Unable to read
    provided function").
D28. An NS8 action refused by its own input check ("validation-failed at
    step .../validate-input.json"): nothing was changed, and the person
    who ran it saw the error.
