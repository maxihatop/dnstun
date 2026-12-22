# dnstun

A lightweight Cloudflare DynDNS updater that does not trust any single
"what is my IP" service.

## Why

The usual DynDNS script asks one external service (ipify, ifconfig.me, ...)
for the public address and writes whatever comes back straight into DNS.
That makes the whole setup totally dependent on one server:

- **It may be unavailable.** The service is down, rate-limits you, or simply
  its own DNS name does not resolve: no update.
- **It may be compromised or lie.** Whoever controls that one server (or its
  DNS) can point every domain using it to an arbitrary address and take over
  the traffic. Since the attacker now receives the domain's traffic, they can
  also pass HTTP-01 validation and obtain a TLS certificate for it.
- **It may return garbage.** Typical scripts paste the reply into the API
  request unchecked.

dnstun removes this single point of failure. It asks a few STUN servers,
picked at random from a list of several hundred independent operators, and
accepts the address only when they agree. The set of servers is different
on every run. To get a fake address accepted, an attacker would have to
control most of the servers that one particular run happened to pick.

## How it works

1. A buffer is read once from `/dev/urandom`: twelve 96-bit STUN transaction
   IDs, the random start delay for `-s`, and the start position and step
   for walking the server list.
2. The built-in server list (`gen-stun-list.racss`) is walked pseudo-randomly:
   an odd step over a power-of-two ring visits every entry without repeats.
3. STUN Binding requests (RFC 5389) are sent in parallel from one UDP socket.
   A reply is accepted only if the transaction ID, the server address and
   port, and the message type (Binding Success Response) all match.
4. One server IP is one vote. A server whose name resolves to an address
   that was already asked, or to a private/reserved address, is skipped.
   Private/reserved addresses in replies are discarded.
5. The address is accepted when at least 3 servers answered and the leader
   holds at least 3/4 of the votes. dnstun starts with 3 requests and adds
   more only on disagreement or timeout, up to 12 servers. If the quorum
   cannot be reached anymore, it exits with an error and leaves DNS alone.
6. The state file holds `IP config_hash`. If both match, dnstun exits
   silently. Otherwise every configured A record is updated via curl. The
   state file is written only if all updates succeeded, so a partial
   failure is retried on the next run. Editing the config also triggers a
   full update.

Normally a run costs 3 small UDP exchanges. curl is spawned only when the
address or the config changes.

## Build

    make
    make install        # to /usr/local/bin; override with PREFIX=

Requires a C99 compiler. curl is needed at run time.

## Usage

    dnstun [-v] [-n] [-s sec] /usr/local/etc/dnstun.conf

- `-v` verbose: print the STUN exchange and voting to stderr
- `-n` dry run: print the voted address and exit; Cloudflare is not touched
  and no config is needed
- `-s sec` sleep a random 0..sec-1 seconds before asking STUN servers
  (at most 3600). Cron starts jobs at second 0 of the minute on every
  machine; the random delay spreads the load on public STUN servers.
  Keep it well below the cron period. `SIGHUP` cuts the sleep short and
  makes dnstun proceed at once.

crontab:

    */5 * * * * /usr/local/bin/dnstun -s 120 /usr/local/etc/dnstun.conf

Exit status: 0 for no change or updated, 1 for an error, 2 for bad usage.
Each updated domain is reported on stdout, and errors go to stderr.

## Configuration

See `dnstun.conf.example`. The file must not be accessible by group or
others (`chmod 600`), otherwise dnstun refuses to run.

- `key = value`; everything after `#` is a comment; lines without `=` are ignored
- an unknown key is an error
- `token`: Cloudflare API token with Zone.DNS Edit permission
- `state`: path to the state file
- `curl`: path to curl (optional; cron's `PATH` usually lacks `/usr/local/bin`)
- `domain = zone_id name`: one line per A record; the record must already exist

The token is passed to curl through stdin (`curl -K -`), so it never
appears in any process's argument list.

The server list is a separate file included at build time. To update it,
replace `gen-stun-list.racss` and rebuild.

## Threat model

Protects against:

- one or several lying or broken STUN servers (3/4 of randomly chosen
  servers must agree, and the set changes every run)
- unavailable servers and unresolvable server names (another one is asked)
- forged replies from an off-path attacker (random 96-bit transaction ID,
  source address and port check)
- DNS spoofing that points many STUN names at one host (one IP, one vote)
- injection into the Cloudflare request (the address is formatted by dnstun
  itself, not copied from a reply)

Does not protect against:

- an on-path attacker (your ISP, a compromised router). STUN is not
  authenticated, so such an attacker can forge every reply.

Note: behind carrier-grade NAT, STUN reports the carrier's address. The
record will be updated, but inbound connections will not reach you.
