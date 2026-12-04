# Deployment

Everything the Pi runs is described here rather than living only on the Pi.
Before this directory existed, the unit files and the nginx config were typed
in by hand during setup and then drifted, which meant the deployed shape of
the system was not reviewable and could not be rebuilt from the repository.

## Ownership

The code tree belongs to root. The service account owns only what it has to
write:

| Path | Owner | Why |
|------|-------|-----|
| `/opt/threat-radar` and everything under it | `root:root` | Nothing that executes as `radar` can edit code that root later runs |
| `data/` | `radar:radar`, mode 750 | The database, the WAL index and captured samples |
| `spool/` | `radar:radar`, mode 750 | Where the pull unpacks logs before ingestion |
| `.ssh_pull`, `.ssh_pull.pub`, `.ssh_known_hosts` | `radar:radar`, key mode 600 | The pull transport runs as the service account |
| `/run/threat-radar` | `radar:radar`, mode 750 | Lock files, created by the units through `RuntimeDirectory` |

The processes that parse attacker-controlled data run as `radar`. If that
account could also write the code root runs on the next deploy, a bug in a
parser would become a path to root. `deploy/install-ownership.sh`
moves an existing install onto this model and `deploy/update.sh` keeps it
there on every deploy.

Root should not have a `safe.directory` entry for the repository. That entry
exists to let root work in a tree someone else owns, which is the situation
this model removes.

## Secrets

Configuration that is specific to a deployment, or secret, lives outside the
repository in `/etc/threat-radar/`, and each unit reads only the file it
needs:

| File | Read by | Holds |
|------|---------|-------|
| `web.env` | `radar-web` | Display and sizing settings, no credentials |
| `pull.env` | `radar-pull` | The sensor's tailnet address |
| `intel.env` | `radar-intel` | VirusTotal and abuse.ch API keys |
| `excluded_sources.txt` | `radar-intel` | Operator addresses kept out of analysis |
| `credential_tags.local.json` | `radar-intel`, `radar-web` | Credential rules that would identify this sensor |
| `team.env` | `radar-team` | The model token for the intel team's stages |
| `team-pub.env` | `radar-team-sync`, `radar-team-publish` | The knowledge base repository name and the mail addresses, no credentials |
| `team-pub/github-token`, `team-pub/smtp-password` | `radar-team-sync`, `radar-team-publish` | Loaded with `LoadCredential`, so only those two units can read them |

Splitting the files means the dashboard process never holds the API keys,
which it has no use for.

## Units

`deploy/systemd/` holds the installed units. Each one is confined to what it
needs: no capabilities, no new privileges, a read-only filesystem
apart from one or two `ReadWritePaths`, a system call filter, and no network
at all for ingest, enrichment and pruning; the dashboard may use the
loopback interface and nothing else. The insights worker reaches the
internet for reputation lookups and submissions, the trends worker for its
feeds, and the intel team's units for the model API, GitHub and mail.

The intel team runs as two accounts of its own, `radar-team` and
`radar-team-pub`, each owning one directory under `/var/lib`. `docs/TEAM.md`
covers why there are two and how to set them up. Its units are installed
with the rest and do nothing until their timers are enabled.

Drop-ins under `/etc/systemd/system/radar-*.service.d/` override these files.
The settings that used to live in drop-ins are folded into the units here, so
any drop-in still on disk is drift; `update.sh` lists them when it runs.

## nginx

`deploy/nginx/radar.conf` is the dashboard vhost. The application sets its own
security headers, so nginx sets none. Denials specific to a deployment, such
as the sensor's own tailnet address, go in `/etc/nginx/radar-local-deny.conf`,
which the vhost includes before its allow list.

## nginx service hardening

`deploy/systemd/nginx.service.d/10-hardening.conf` confines the nginx service
itself, as opposed to the vhost above. It is installed by hand rather than by
`update.sh`, because that script only manages units it owns and overwriting a
drop-in for a distribution package is not something a routine deploy should do:

```bash
sudo install -D -m 644 deploy/systemd/nginx.service.d/10-hardening.conf \
  /etc/systemd/system/nginx.service.d/10-hardening.conf
sudo systemctl daemon-reload && sudo systemctl restart nginx
```

## Deploying

```bash
sudo /opt/threat-radar/deploy/update.sh              # code only
sudo /opt/threat-radar/deploy/update.sh --config     # code, units and nginx
```

Without `--config` the script reports configuration differences and changes
nothing, so a routine deploy cannot alter the shape of the deployment by
accident. With it, units are installed and systemd is reloaded, and the nginx
config is installed only if `nginx -t` passes.

## Decommissioned on the Pi

As of 2026-12-04 the project is stopped on the Pi to take load off it. The
Hetzner sensor was shut down on 2026-11-24, so no new data was arriving.
`deploy/decommission.sh --apply` stopped and disabled every unit under
`deploy/systemd/` that was installed, timers before their services, and
removed the `sites-enabled` symlink to the radar vhost before reloading
nginx. nginx itself still runs. Without `--apply` the script prints what it
would do and changes nothing.

Nothing was deleted. The database and samples in `data/`, the spool, the
team's directories under `/var/lib`, the credentials in `/etc/threat-radar/`,
the service accounts, the unit files and `sites-available/radar` are all
still on disk, and the script ends by printing how much space each data path
uses. The units that were enabled, and the nginx symlink, are recorded in
`/etc/threat-radar/decommissioned`. To bring the project back:

```bash
sudo /opt/threat-radar/deploy/recommission.sh --apply
```

That enables and starts the recorded units and puts the symlink back.
`radar-pull` fails until the sensor is running again. `deploy/update.sh`
restarts `radar-web`, `radar-ingest` and `radar-enrich`, so running it while
the project is decommissioned starts those three until the next reboot;
run `decommission.sh --apply` again afterwards.
