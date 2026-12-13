# Ironveil Systems -- FieldLink

![banner](banner.jpeg)

**Difficulty: Noob tier.** The first box of **Ironveil Systems**, a
new 8-tier reverse-engineering/cryptography game -- a separate ladder
from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating applied-crypto/RE audit of Ironveil's
proprietary, never-independently-reviewed in-house protocols, climbing
toward a full protocol-and-binary compromise in later tiers.

This box: a custom TCP service ("FieldLink") whose "encryption" is a
single-byte repeating XOR -- reverse-engineer the stripped binary to
recover the key, decode the protocol, and use what it leaks to get an
SSH foothold and a sudo/GTFOBins (`awk`) privilege escalation.
10 real flags, no decoys.

> "They told me they rolled their own crypto because they didn't trust
> anyone else's. First thing I found didn't need breaking. It just
> needed reading." — see [`STORY.md`](STORY.md) for the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/fieldlinkd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/ironveil-noob-fieldlink/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/ironveil-noob-fieldlink:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7421:7421 -p 22:22 \
    ctf-boxes/ironveil-noob-fieldlink:latest
```

You'll need a disassembler (Ghidra, radare2) or just `objdump`/`strings`
for this tier -- nothing more advanced is required yet.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
