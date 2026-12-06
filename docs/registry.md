# Registry: publish and pull

A registry is a directory of your public material: your public key, your tags, your revocation
list, your status list and a signed `index.jws` that lists every file with its SHA-256. It is plain static files.
Serve it with any static HTTPS server, a file share or a git repository; agent-tag has no server
and no git client.

Owner side:

```sh
agent-tag publish --to ./registry
```

Put `./registry` where others can read it. Publish again after you issue or revoke tags. Each
publication is signed with a higher sequence number and an expiry (`--ttl`, default 7 days), and
`--next-update` says when the next one is due. A publication keeps the tags already in the
directory, and its revocation list when that one is newer than your store's (your store then takes
it over), so publishing from a second machine never drops a tag or un-revokes one.

Other machine:

```sh
agent-tag trust alice.pub                  # the owner's public key, obtained out of band
agent-tag pull https://example.com/alice/registry
agent-tag verify agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
```

If you signed an [allow-list](inventory.md#the-allow-list) of MCP servers, skills, hooks and rules
files (`agent-tag allow`), or the digests of the managed settings files you generated (`agent-tag managed generate`, kind `managed`), `publish` carries it as `allowlists/<key id>.al`, an optional file kind of
the index that a pull verifies against the index and your key, like the revocation list. A machine
that trusts your key then stops flagging what you approved in `scan --inventory` and `report`; an
older agent-tag that does not know the file kind ignores it and still pulls the registry
([specification section 10.2](spec.md#102-index)).

The registry also serves the owner's public key as `keys/<key id>.pub`. Before you trust it,
compare the fingerprint that `trust` prints with the one the owner gave you: the registry's
signature only proves that the registry and the key belong together.

`verify` and `run` find the tag by its id in the cached registry, so the signed tag never has to
be copied to the machine. A source ending in `.jws` names the document itself; anything else is a
registry directory. Only `http://`, `https://` and local paths are supported. `pull` refuses, and
caches nothing for, a source whose signature is wrong, whose signer is not trusted, that has
expired, that is older than one already seen, whose files do not match their hashes, or that is
larger than the limits (64 KiB per tag, 64 MiB per registry). Over plain `http://` it says so:
anyone on the path can read the tags.

Revocation: `agent-tag revoke <id>`, then `agent-tag publish --to ./registry`; after the next
`pull` on another machine, `run` refuses the tag there. That machine learns nothing until it
pulls, so schedule it. With no arguments `agent-tag pull` fetches every source it already knows,
which suits cron, a systemd timer or the Windows Task Scheduler (a scheduled pull and a manual one
wait for each other):

```sh
agent-tag pull      # for example hourly
```

Status list: next to `revocations/<key id>.rl` the registry carries `statuslists/<key id>.sl`, the
same revocations as a Token Status List (RFC-to-be 10100, [Standards interop](standards.md#token-status-list-revocation-rfc-to-be-10100)).
Every tag `issue` signed holds one bit in it, and `revoke` flips that bit together with the
revocation list entry, so `publish` after a revocation distributes both and `pull` verifies both.
The list is a standard `statuslist+jwt`: an SD-JWT or passport verifier that knows the draft can
read the file where you serve it (`issue --status-uri <URL>` writes that URL into the tags), and
agent-tag itself reads it from the pulled registry, from `--revocations <file>` or from the
machine policy's `statuslists/` directory. `pull` refuses a status list older than one seen, as it
does a revocation list. A registry published by an agent-tag older than v44 has no status list;
tags that point at one are then checked by the revocation list alone, unless the machine policy
requires fresh revocation data.

`publish` also writes `.well-known/http-message-signatures-directory`, a JWK Set of your owner key
and your delegated device keys in the form of a Web Bot Auth key directory, for gateways and other
verifiers that know a URL rather than a registry ([Standards interop](standards.md#publish-a-key-directory)).
It is not part of the signed index.

A published tag is public. Anyone who can read the registry can run the genuine launcher under an
unbound tag on a machine that trusts your key. Bind tags (`--this-user`, `--exe-file`, `--signer`,
`--host`) before you publish them; `publish` warns about every valid tag with neither a user nor an
executable binding.

## Org trust bundle

To avoid copying every owner's key to every machine, an organisation key can sign a bundle that
lists the owner keys to trust and the registries to pull:

```sh
agent-tag bundle --key <org key> --owner alice.pub --owner bob.pub \
    --registry https://example.com/alice/registry --name "Example Org" --out bundle.jws
agent-tag trust --org org.pub               # on each machine: trust the org key
agent-tag pull https://example.com/bundle.jws
```

Bundles are pulled first; their owners become trusted and their registries are pulled in the same
run. A registry path in a bundle may be relative to where the bundle is served, so one static site
or git repository can hold the bundle and all registries. A bundle served over HTTP can only point
at URLs, never at local files, and a bundle lists registries only, not other bundles. Sign a new
bundle to add or remove an owner: only the newest bundle of an org key counts, so a removed owner
stops being trusted as soon as a machine pulls the new bundle. A bundle expires like an index
(`--ttl`, default 30 days), and an expired bundle trusts nobody, so a machine that stops pulling
loses the owners at the latest then. Under a machine policy the org keys are those in the
policy's `org/` directory.
