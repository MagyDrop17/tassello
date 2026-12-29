# HTTPS: which certificate

Over plain HTTP, passwords, sessions and hubs' tokens cross the network readable. Tassello serves
HTTPS by itself. This page is about where its certificate comes from.

Words used here: a **robot** is a computer running Tassello. A **hub** is a Tassello that shows
several robots ([fleet.md](fleet.md)). An **authority** (CA) is whoever signs certificates:
browsers and hubs accept a certificate with no question when they trust its authority.

## Which one is yours

| Situation | Certificate from | Browser warning | Hubs after a renewal |
|---|---|---|---|
| Nothing: no domain, no company authority | Tassello itself: [`--tls`](#--tls-tassellos-own-certificate) | Once per device, and again after each renewal | Pinned: remove the robot and add it again (about every 26 months) |
| A domain of your own | [Let's Encrypt](#a-domain-and-lets-encrypt) | None | Nothing to do |
| Active Directory, or a company authority | [AD Certificate Services](#active-directory-certificate-services), or your authority | None on computers that trust it | Nothing to do, if the hub trusts the authority |
| No company authority, and you want your own | [step-ca](#step-ca-your-own-authority) | None on devices that trust its root | Nothing to do, if the hub trusts the root |
| Robots on a VPN | [Tailscale or NetBird](#tailscale-and-netbird) | None | Nothing to do |

"Nothing to do" is for browsers and hubs. Phones using the app must still pair again after every
renewal: see [Phones](#phones).

## Certificate files

Every option but `--tls` and NetBird's proxy gives you two PEM files:

```bash
tassello --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem
```

- The certificate file holds the robot's certificate first, then any intermediate authorities.
- The key file must have no passphrase.
- The certificate must name the address people and hubs use, e.g. `robot1.example.com`. A name
  in a certificate does not cover the robot's IP address.
- The user Tassello runs as must be able to read both files. If not, it does not start.

**Renewed files are picked up without a restart.** Tassello looks at both files once a minute. It
uses the new pair only if it can be read, the key matches the certificate and the certificate has
not expired. If not, it keeps serving the previous one and, when the next look finds the same, says
so in its log (a renewal caught halfway, between its certificate and its key, is not warned of). It
also warns when less than 14 days and less than a quarter of the certificate's lifetime are left,
and once it has expired.

### As a service

In the README's [unit](../README.md#as-a-service), the flags go after `exec tassello`, inside the
quotes, with full paths (a service starts in `/`):

```ini
ExecStart=/bin/bash -c 'source /opt/ros/jazzy/setup.bash && exec tassello --tls-cert /etc/tassello/tls/cert.pem --tls-key /etc/tassello/tls/key.pem'
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl restart tassello
```

### Did it work

- The log says so at start: `journalctl -u tassello -b | grep -i https`. With `--tls`, it prints
  the certificate's SHA-256.
- Open **`https://`**`robot1.example.com:8080`, with the port: the old `http://` address and its
  bookmarks no longer answer.
- What the robot serves, seen from another computer:

  ```bash
  openssl s_client -connect robot1.example.com:8080 -servername robot1.example.com </dev/null \
    | openssl x509 -noout -subject -ext subjectAltName -dates -fingerprint -sha256
  ```

When it does not start, or a browser or hub refuses it:

| Says | Why |
|---|---|
| `--tls-cert …` or `--tls-key …: EACCES` | The user Tassello runs as cannot read the file |
| `--tls-key …: … (a key with a passphrase cannot be used)` | Remove it: `openssl pkey -in key.pem -out key-open.pem` |
| `… the key is not the certificate's` | The two files are of different certificates |
| The browser: the name does not match | The address used is not in the certificate's names (an IP address, or another name) |
| The hub: `--tls-ca needs Node 22.19+ or 24.5+` | Update Node.js on the hub |

## `--tls`: Tassello's own certificate

Nothing to prepare: `tassello --tls`. See the **HTTPS** point of the README's
[Security](../README.md#security) section. Browsers warn once per device, and hubs and phones pin
the certificate.

You can move to a certificate of an authority later: replace `--tls` with `--tls-cert` and
`--tls-key`, and restart. See [Hubs](#hubs) for what hubs do then.

## A domain and Let's Encrypt

For a domain whose DNS you manage. With the DNS challenge, the robot needs no port open to the
internet, and `robot1.example.com` may point to a private address. It does need to reach Let's
Encrypt and your DNS provider.

Install [certbot](https://certbot.eff.org/) and its
[plugin for your DNS provider](https://eff-certbot.readthedocs.io/en/stable/using.html#dns-plugins)
(it also tells how to give the plugin your provider's credentials):

```bash
sudo certbot certonly --dns-<provider> -d robot1.example.com
```

The files are in `/etc/letsencrypt/live/robot1.example.com/`: `fullchain.pem` and `privkey.pem`.
If Tassello may read them, point at them:

```bash
tassello --tls-cert /etc/letsencrypt/live/robot1.example.com/fullchain.pem \
         --tls-key /etc/letsencrypt/live/robot1.example.com/privkey.pem
```

By default only root may. Do not run Tassello as root for this: its terminals would be root's.
Either give a group of the Tassello user read access to them, or copy them with a deploy hook,
which certbot runs after each renewal. For a service running as the user `robot`, save this as
`/etc/letsencrypt/renewal-hooks/deploy/tassello.sh`:

```sh
#!/bin/sh
set -e
[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/robot1.example.com ] || exit 0
install -d -o robot -g robot -m 700 /etc/tassello/tls
install -o robot -g robot -m 644 "$RENEWED_LINEAGE/fullchain.pem" /etc/tassello/tls/cert.pem
install -o robot -g robot -m 600 "$RENEWED_LINEAGE/privkey.pem" /etc/tassello/tls/key.pem
```

Make it executable, and run it once by hand, as certbot runs it only at renewals:

```bash
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/tassello.sh
sudo RENEWED_LINEAGE=/etc/letsencrypt/live/robot1.example.com \
     /etc/letsencrypt/renewal-hooks/deploy/tassello.sh
```

Then start Tassello with `--tls-cert /etc/tassello/tls/cert.pem --tls-key /etc/tassello/tls/key.pem`
([as a service](#as-a-service)). After each renewal, it sees the new files within a minute.

## Active Directory Certificate Services

Ask whoever runs your authority for a certificate from a **Web Server** template, with the
robot's DNS name as its subject alternative name (SAN), e.g. `robot1.corp.example.com`. To get it
as a `.pfx` file, the template must allow exporting the private key.

Convert the `.pfx` to PEM. The first command takes the robot's certificate, the second adds the
authorities the `.pfx` holds (export it with all certificates in the path):

```bash
umask 077
openssl pkcs12 -in robot.pfx -clcerts -nokeys -out cert.pem
openssl pkcs12 -in robot.pfx -cacerts -nokeys >> cert.pem
openssl pkcs12 -in robot.pfx -nocerts -nodes -out key.pem
```

If OpenSSL 3 says the algorithm is unsupported (an old export), add `-legacy`. `key.pem` has no
passphrase. Hand both to the user Tassello runs as (here `robot`), then delete the copies and the
`.pfx`:

```bash
sudo install -d -o robot -g robot -m 700 /etc/tassello/tls
sudo install -o robot -g robot -m 644 cert.pem /etc/tassello/tls/cert.pem
sudo install -o robot -g robot -m 600 key.pem /etc/tassello/tls/key.pem
rm cert.pem key.pem robot.pfx
```

Renewal is your authority's: replace the two files by hand, or let
[certmonger](https://pagure.io/certmonger) renew them (it needs a way into AD CS, such as NDES).
Tassello picks the new files up by itself.

For hubs you also need the root authority's certificate, in PEM ("Base-64 encoded" when exported
from Windows). From a binary (DER) `.cer`:

```bash
openssl x509 -inform der -in company-ca.cer -out company-ca.pem
```

## step-ca: your own authority

[step-ca](https://smallstep.com/docs/step-ca/) is a small authority you run yourself. With the
`step` tool set up on the robot to reach it, as the user Tassello runs as
([`step ca bootstrap`](https://smallstep.com/docs/step-cli/reference/ca/bootstrap/)):

```bash
sudo install -d -o robot -g robot -m 700 /etc/tassello/tls
step ca certificate robot1.lan /etc/tassello/tls/cert.pem /etc/tassello/tls/key.pem
```

Start Tassello with `--tls-cert /etc/tassello/tls/cert.pem --tls-key /etc/tassello/tls/key.pem`
([as a service](#as-a-service)).

Its certificates are short-lived (24 hours unless the authority says otherwise), so they must be
renewed all the time, through restarts too. Save this as
`/etc/systemd/system/tassello-cert.service`:

```ini
[Unit]
Description=Renew Tassello's certificate
After=network-online.target

[Service]
User=robot
ExecStart=/usr/bin/step ca renew --daemon /etc/tassello/tls/cert.pem /etc/tassello/tls/key.pem
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tassello-cert
```

Tassello sees each renewed certificate within a minute. Step-ca's
[renewal docs](https://smallstep.com/docs/step-ca/renewal/) have other ways.

For a 24 hour certificate, Tassello logs "expires on …: renew it" only when less than 6 hours are
left: renewal is not working.

Browsers and hubs must trust the root authority. `step ca root root_ca.crt` downloads it.

## Tailscale and NetBird

**Tailscale.** With HTTPS certificates enabled for your tailnet
([Tailscale's docs](https://tailscale.com/kb/1153/enabling-https)):

Tassello cannot read what `sudo tailscale cert` writes: the files are root's. So fetch them with a
script that also hands them to the user Tassello runs as. For a service running as the user
`robot`, save this as `/etc/cron.daily/tassello-cert` (no dot in the name, or cron skips it):

```sh
#!/bin/sh
set -e
install -d -o robot -g robot -m 700 /etc/tassello/tls
tailscale cert --cert-file /etc/tassello/tls/cert.pem --key-file /etc/tassello/tls/key.pem \
    robot1.<your-tailnet>.ts.net
chown robot: /etc/tassello/tls/*.pem
chmod 600 /etc/tassello/tls/key.pem
```

Make it executable and run it once now. Cron then runs it daily:

```bash
sudo chmod +x /etc/cron.daily/tassello-cert
sudo /etc/cron.daily/tassello-cert
```

Start Tassello with `--tls-cert /etc/tassello/tls/cert.pem --tls-key /etc/tassello/tls/key.pem`
([as a service](#as-a-service)). It picks a renewed certificate up within a minute. Tailscale's certificates expire after 90 days.
Use the `.ts.net` name in browsers and hubs.

**NetBird.** Use NetBird's reverse proxy, which serves HTTPS in front of Tassello
([NetBird's docs](https://docs.netbird.io/)), or bring certificate files from one of the options
above.

## Hubs

A hub checks each robot's certificate. It trusts the public authorities Node.js ships with (Let's
Encrypt among them), **those its own computer trusts**, and those of `--tls-ca`. The last two
need Node.js 22.19 or later (or 24.5 or later) on the hub. On an older one, the computer's
authorities are not used and `--tls-ca` stops with a message.

For a company authority or step-ca, do one of these **on the hub**.

Add the authority to the computer. On Debian or Ubuntu (the file must end in `.crt`):

```bash
sudo cp company-ca.pem /usr/local/share/ca-certificates/company-ca.crt
sudo update-ca-certificates
```

Then restart the hub.

Or give Tassello the file. Give it to the hub **and** to the `tassello robots` commands:

```bash
tassello --hub --tls-ca /etc/tassello/company-ca.pem
tassello robots add tb1 https://robot1.corp.example.com:8080 --user admin --tls-ca /etc/tassello/company-ca.pem
```

A robot added with `--tls-ca` only, on a hub started without it, is added but not reached.

Add each robot by the name in its certificate, not by its IP address. When the hub trusts the
certificate, no `--fingerprint` is asked for.

**Moving a robot from `--tls` to an authority's certificate.** The hub pinned the old
certificate. It also accepts a new one that a trusted authority vouches for, **for the address the
hub has for the robot**. So there is no need to remove and add the robot, if:

- the hub trusts the authority (above), and
- the new certificate names that address. A robot added as `https://10.0.0.21:8080` whose new
  certificate only says `robot1.corp.example.com` must be removed and added again by name.

```bash
tassello robots remove tb1               # on the hub
tassello tokens remove hub-<hostname>    # on the robot: the hub's token (tassello tokens list)
tassello robots add tb1 https://robot1.corp.example.com:8080 --user admin   # on the hub
```

Add `--tls-ca company-ca.pem` to the `add` if you use it. The hub cannot reach the robot to revoke
its old token, hence the second command: run it as the user the robot's Tassello runs as.

**What a pin is worth then.** Once an authority the hub trusts vouches for a pinned robot's
certificate, the hub accepts it. So a pinned robot is only as safe as the authorities the hub's
computer trusts (its system store, and `--tls-ca`). That includes the roots of TLS inspection
(Zscaler, Netskope…) or of development tools (mkcert), where the computer has them. The hub's log
says so whenever it accepts a pinned robot this way, once for each new certificate.

## Phones

The phone app (see [mobile.md](mobile.md)) still pins the certificate itself, whoever signed it.
**After every renewal, phones must pair with the robot again.** With Let's Encrypt or Tailscale
that is about every two months, with step-ca daily. If people use the app, `--tls` (about every 26
months) is for now the better choice. Phones' browsers are not affected: they behave like any
browser.

With `--tls`, the page showing the pairing link was reached past a certificate warning, so it
proves nothing by itself. Before pairing, compare the SHA-256 in the browser's warning (its
certificate details) with the one Tassello printed at start.
