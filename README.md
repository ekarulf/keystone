# Keystone

**Give your computer temporary access to AWS.**

Run AWS commands and scripts without saving a long-lived AWS access key. Your
computer proves its identity with a private key that stays in its hardware.
AWS issues temporary credentials for the role you choose, and Keystone gets
fresh credentials as needed.

On a Mac, you can also use Keystone to log in to a server with SSH or push code
to Git with a separate hardware-protected key.

## Install

On an Apple silicon Mac, install Keystone with Homebrew.

```sh
brew install ekarulf/tap/keystone
```

[GitHub Releases](https://github.com/ekarulf/keystone/releases) provides binaries
and SHA-256 checksums for Apple silicon macOS, x86-64 Windows, and x86-64 Linux.
Keystone uses the Mac's Secure Enclave or an enabled TPM 2.0 on Windows and
Linux. Linux also needs the [TPM runtime libraries and device access](#linux-tpm-setup).

## AWS workflow

The example creates a profile named `personal` for a computer named
`my-laptop`. For the one-time setup, you'll need Node.js, npm, and existing
AWS credentials that can deploy the generated AWS CDK stack in `us-east-1`.

**Create the device identity.** Run this on the computer that will use AWS.
Keystone generates its key, issues a device certificate, and writes an
infrastructure project to `keystone-infra`.

```sh
keystone bootstrap --profile personal --region us-east-1 --ca-mode ephemeral \
    --device-name my-laptop --generate-cdk ./keystone-infra
```

**Connect the device to your AWS account.** Review the generated resources
with `cdk diff`, then deploy them using your existing AWS credentials. The
default role can establish a session. Add the permissions your workload needs
to that role before using it to access AWS resources.

```sh
cd keystone-infra
npm install
npx cdk diff
npx cdk deploy --outputs-file cdk-outputs.json
keystone infra cdk sync-profile --profile personal --outputs ./cdk-outputs.json
keystone test --profile personal
```

**Use it from the AWS CLI.** Add this profile to your AWS config file
(`~/.aws/config` on macOS and Linux). Set `credential_process` to the absolute
path to your installed executable. The example uses the default Apple silicon
Homebrew path. For a custom Homebrew prefix, use the path reported by
`brew --prefix keystone` followed by `/bin/keystone`.

```ini
[profile keystone-personal]
credential_process = /opt/homebrew/opt/keystone/bin/keystone credential-process --profile personal
region = us-east-1
```

```sh
aws sts get-caller-identity --profile keystone-personal
```

The returned ARN identifies the role and the `my-laptop` session. AWS SDKs
that support process credentials can use the same profile.

## Secure Enclave SSH agent (macOS)

SSH works independently of AWS enrollment. Create an SSH identity on your Mac
and start the agent in the foreground.

```sh
keystone ssh init my-keystone-id
keystone ssh agent my-keystone-id
```

The first command prints the public key. Add it to your server's
`authorized_keys` or your Git hosting account. Leave the agent running, then
connect from a second terminal using the generated SSH configuration. Replace
`user@host` with your SSH destination.

```sh
ssh -F "$HOME/Library/Application Support/Keystone/ssh/my-keystone-id/ssh_config" user@host
```

<details>
<summary>Use the key with an existing SSH configuration</summary>

`keystone ssh public-key my-keystone-id` prints the public key again.
`keystone ssh config my-keystone-id` prints the settings to copy into the
matching `Host` block in `~/.ssh/config`.

```sshconfig
Host *
    IdentityAgent "/Users/YOUR_USER/Library/Application Support/Keystone/ssh/my-keystone-id/agent.sock"
    IdentityFile "/Users/YOUR_USER/Library/Application Support/Keystone/ssh/my-keystone-id/identity.pub"
    IdentitiesOnly yes
```

Keystone generates these files in its own identity directory. Repeating
`ssh init` preserves the key. If you set `--home` or `KEYSTONE_HOME`, use the
same directory for initialization and the agent. To list the public key and
test a signature, run the following OpenSSH commands.

```sh
keystone_ssh_dir="$HOME/Library/Application Support/Keystone/ssh/my-keystone-id"
SSH_AUTH_SOCK="$keystone_ssh_dir/agent.sock" ssh-add -L
SSH_AUTH_SOCK="$keystone_ssh_dir/agent.sock" ssh-add -T "$keystone_ssh_dir/identity.pub"
```

The agent serves one identity. It uses an owner-only directory and socket.
Processes running as your user can request signatures while the agent is
running. Forwarding the socket grants the remote host that ability too. The
agent supports listing and signing only. Start it again when you need it.

</details>

## Other ways to use a device identity

- **Authenticate to your own service.** `keystone token` prints a short-lived
  signed token using an existing profile. Configure the service to trust the
  device's public key and verify the signature, issuer, audience, and expiry.
- **Access a Google service account (Unix).** `keystone google-token --profile chromebook`
  uses an enrolled device and the Google policy configured for that profile
  to obtain a scoped access token. Its output is secret.
  [Google setup and consumer guide](docs/GOOGLE.md).

For example, a service that trusts the `service` profile's key can accept a
token issued for its own URL.

```bash
keystone token \
  --profile service \
  --issuer https://auth.example.com \
  --audience https://api.example.com
```

Issuer and audience must be absolute HTTPS URLs without embedded credentials
or fragments. Use the exact URLs configured on the service, including any
trailing slash. The default token lifetime is five minutes. Set `--ttl` to a
value from `1m` to `15m` to change it.

## Technical details

- **AWS authentication.** The Secure Enclave or TPM signs an IAM Roles Anywhere
  `CreateSession` request with a non-exportable P-256 key. AWS checks the
  X.509 device certificate and signature. Keystone hands the temporary
  credentials to the CLI or SDK through `credential_process`. Local programs
  running as your user can still request credentials, and issued credentials
  remain usable until they expire.
- **Certificates.** The default bootstrap issues one device certificate and
  discards the temporary certificate authority (CA) key. For multiple devices
  or repeat issuance under the same trust anchor, use the reusable CA below.
- **SSH and service tokens.** The macOS SSH agent signs with a separate
  Secure Enclave P-256 key using [OpenSSH's ECDSA format](https://www.rfc-editor.org/rfc/rfc5656).
  The default key policy allows signing after the first unlock without a Touch ID
  prompt. Service tokens use the AWS profile's device key to sign ES256 JWTs.

The [design document](docs/DESIGN.md) covers the trust model, key storage,
certificate rotation, and revocation.

### KMS-backed reusable CA

Administrators can issue or renew certificates for a group using an existing
AWS KMS key. Create it with key spec `ECC_NIST_P256`, usage `SIGN_VERIFY`, and
algorithm `ECDSA_SHA_256`. The CA private key stays in KMS. Enrolled devices
need no KMS permissions.

<details>
<summary>Initialize the CA, enroll a device, and grant signing permissions</summary>

On the administrator's machine, initialize the public CA certificate.

```bash
keystone ca init \
    --kms-key arn:aws:kms:us-east-2:123456789012:key/EXAMPLE \
    --region us-east-2 \
    --subject "CN=Keystone Device CA,O=Example" \
    --validity 10y \
    --output ca.pem
```

On the device, create its key and a certificate signing request (CSR).

```sh
keystone init --profile devices --region us-east-2
keystone enroll csr --profile devices --device-name alice-laptop --output alice.csr
```

Transfer the CSR to the administrator. After verifying the request, sign it
on the administrator's machine.

```sh
keystone ca issue \
    --kms-key arn:aws:kms:us-east-2:123456789012:key/EXAMPLE \
    --region us-east-2 \
    --ca-certificate ca.pem \
    --csr alice.csr \
    --validity 1y \
    --output alice.pem
```

Return the signed certificate and public CA certificate to the device and install them.

```sh
keystone enroll install --profile devices --certificate alice.pem --chain ca.pem
```

The CA commands use the standard AWS credential provider chain. Use
`--aws-profile` to select an administrator profile. The following policy
restricts signing to the required algorithm while allowing the public key to
be read. Replace the sample key ARN with your own.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "kms:GetPublicKey",
      "Resource": "arn:aws:kms:us-east-2:123456789012:key/EXAMPLE"
    },
    {
      "Effect": "Allow",
      "Action": "kms:Sign",
      "Resource": "arn:aws:kms:us-east-2:123456789012:key/EXAMPLE",
      "Condition": {
        "StringEquals": { "kms:SigningAlgorithm": "ECDSA_SHA_256" }
      }
    }
  ]
}
```

Anyone who can sign with the KMS key can issue certificates for this CA.
Restrict that permission to administrators.

</details>

## Building

Use Rust 1.88 or newer to build the [workspace](crates/). macOS also requires Xcode Command Line Tools to compile
the Swift bridge. Windows uses the system CNG provider. The release binary
is written to `target/release/`.

```sh
cargo build --release --locked -p keystone-cli
```

### Linux TPM setup

Keystone uses TPM 2.0 through the Linux kernel resource manager at
`/dev/tpmrm0`. Enable the TPM in firmware and give the account that runs
Keystone read/write access to that device. On Debian and Ubuntu, first check
the device's group with `ls -l /dev/tpmrm0`; if it is `tss`, an administrator
can run `sudo usermod -aG tss <username>`. Sign out and back in for the
group change to take effect.

To build on Debian or Ubuntu, install `pkg-config` and `libtss2-dev`, then
run `cargo build --release --locked -p keystone-cli`. The x86-64 Linux release
is built on Ubuntu 24.04 and needs the TPM2 TSS ESYS, MU, TCTI loader, and device
TCTI runtime libraries. On Ubuntu 24.04, these are provided by
`libtss2-esys-3.0.2-0t64`, `libtss2-mu-4.0.1-0t64`,
`libtss2-tctildr0t64`, and `libtss2-tcti-device0t64`.

The TPM owner hierarchy must accept empty authorization. Keystone stores
the wrapped signing key in its private identity metadata and uses transient
TPM handles. Clearing the TPM or losing the metadata makes the key
unrecoverable. Linux uses file and TPM-device permissions for unattended
access, so the macOS screen-lock policy has no effect.

Run the hardware regression test on a machine with a TPM:

```sh
cargo test --locked -p keystone-linux --test tpm -- --ignored
```

<details>
<summary>Check the Windows build from macOS</summary>

The GNU target can check Windows code from a Mac. Running hardware tests
requires a Windows machine with a TPM.

```bash
rustup target add x86_64-pc-windows-gnu
brew install mingw-w64
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
  cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu
```

</details>

## Testing

```bash
cargo test --workspace
```

CI runs formatting, Clippy, and tests on macOS, Windows, and Linux, plus a
check with the minimum Rust version. Hosted CI cannot verify hardware signing.
The AWS workflow has been exercised against a real AWS account on a Mac, and
the SSH agent has been checked with `ssh-add` and a real Secure Enclave.

<details>
<summary>Integration tests and release checks</summary>

```bash
# The manual procedures: screen-locked and pre-first-unlock signing, and the
# cases that would require changing an AWS account. These print, they do not run.
cargo test -p keystone-tests --test integration_secure_enclave -- --ignored --nocapture
cargo test -p keystone-tests --test integration_aws -- --ignored --nocapture

# The generated CDK project, compiled and synthesized. Runs npm install.
cargo test -p keystone-tests --test integration_cdk -- --ignored

# Against a dedicated AWS account. Read-only: these call CreateSession and
# sts:GetCallerIdentity and create, modify, and delete nothing.
KEYSTONE_AWS_INTEGRATION_PROFILE=personal \
  cargo test -p keystone-tests --test integration_aws -- --ignored --nocapture
```

The tests cover the role's trust permissions, the device name that appears in
CloudTrail, and the clock-skew error returned by IAM Roles Anywhere.
The golden tests use public test fixtures, including two deliberately
exportable test keys that authenticate nothing. Regenerate the fixtures with
`tests/fixtures/generate.sh`. The [release workflow](.github/workflows/release.yml)
drafts binaries and checksums on version tags. Run `keystone doctor` with an
enrolled profile on real hardware before publishing.

</details>

## License

[MIT](LICENSE).
