# HMAC vs Hash: Length-Extension Demo

A plain hash takes no key, while HMAC mixes a secret key into two nested hash passes. Gluing the key on yourself, as in `sha256(key + message)`, lets anyone who holds one valid tag compute another for a longer message, and HMAC-SHA256 closes that hole.

![HMAC vs hash: a chain of blocks extended past its end, and a second chain sealed inside two frames](assets/banner.webp)

The code here shows both outcomes on a pretend API that lives inside one Python process, signed with a key written in the demo itself. Python 3.8 or newer, standard library only.

```bash
python3 demo.py
python3 -m unittest
```

## HMAC vs hash: the difference

| | Plain hash, SHA-256 | HMAC-SHA256 |
|---|---|---|
| Inputs | message | secret key and message |
| Who can compute it | anyone | holders of the key |
| What a match tells you | the bytes equal the ones that were hashed | the bytes were tagged by someone with the key |
| Extending the message from the output | possible | blocked by the outer hash |
| Typical use | checksums, commitments | API request signing, tokens, webhooks |

A hash published next to a file catches a broken download. It does not stop a person who can replace both the file and the hash, because computing a new hash needs no secret.

## The naive construction: sha256(key + message)

The tempting shortcut is to put the secret in front of the data and hash the result:

```python
def naive_tag(key, message):
    return hashlib.sha256(key + message).hexdigest()
```

Without the key you cannot compute this tag for a message of your choosing from scratch. The trouble is in how SHA-256 works. [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) pads the input, splits it into 64-byte blocks and feeds them one by one into a state of eight 32-bit words. The digest is that final state written out in full. A tag therefore hands its reader the exact point where hashing stopped.

## The attack: resuming SHA-256 from a digest

The padding is predictable. It is one `0x80` byte, some zero bytes and the message length in bits as a 64-bit number. It depends on the length of `key + message` and on nothing inside them.

So a person who knows a message, its tag and the key length can:

1. Work out the padding SHA-256 added after `key + message`. These bytes are called the glue.
2. Load the eight words of the tag as the starting state.
3. Hash a suffix of their choice from that state, counting the bytes already processed.

The result equals `sha256(key + message + glue + suffix)`. The key never appears. In [sha256.py](sha256.py) this takes two extra arguments, a starting state and a byte count:

```python
glue = padding(key_length + len(message))
processed = key_length + len(message) + len(glue)
new_tag = sha256(suffix, state_from_digest(tag_bytes), processed)
forged = message + glue + suffix
```

The key length is the one unknown, and there are few plausible values. The demo tries 1 to 64 and sees which one the toy object accepts.

## Running the demo

The toy API issues a tag for `user=alice&role=viewer`. Its parser lets a repeated field take the last value, a common behaviour that turns the appended `&role=admin` into a change of role. Output of `python3 demo.py`:

```text
== sha256(key + message)
issued message : user=alice&role=viewer
issued tag     : b564f40d94d6c214a045df85960c59631be58ed71bc3ac9af75f0b9aeca0726f
key length     : 16
forged message : b'user=alice&role=viewer\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x010&role=admin'
forged tag     : dc9e79130d1ca361c507e45edd4b21c68f5b2abcd7b5f50bb9854839dcc867f0
accepted role  : admin

== HMAC-SHA256
issued message : user=alice&role=viewer
issued tag     : 2633870c4136c83d7e22908e4cd1f87700c19f56b27fd4f84cc744c5328cd54c
extension      : rejected for every key length from 1 to 64
```

The forged message carries 26 bytes of glue in the middle. The key and the original message add up to 38 bytes, and 26 more fill one 64-byte block. The `\x010` near the end of the glue is the byte `0x01` followed by the byte `0x30`, together 304 bits, or 38 bytes.

| File | What is inside |
|---|---|
| `sha256.py` | SHA-256 in pure Python that can resume from a digest |
| `toyapi.py` | the pretend API with a naive tag and an HMAC tag |
| `demo.py` | the extension, run against both |
| `tests/test_demo.py` | `sha256.py` against `hashlib`, HMAC against the seven SHA-256 vectors of [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231), both demo outcomes |

## Why HMAC stops length extension

[RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) defines the tag as

```text
HMAC(K, m) = H((K xor opad) || H((K xor ipad) || m))
```

The published value is the state of the outer hash, whose input is a padded key followed by an inner digest of fixed size. Extending it would give a hash of that outer input plus extra bytes. The verifier never computes such a thing. For a longer message it first builds a new inner digest and then starts a fresh outer hash over it.

In code the fix is one line, plus a constant-time comparison on the checking side:

```python
tag = hmac.new(key, message, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(tag, received_tag)
```

To see the two passes built step by step, with `ipad` and `opad` written out, read the [HMAC walkthrough with a worked example](https://labelgeneraltypify.github.io/provably-fair-guide/hmac/?utm_source=github&utm_medium=readme&utm_campaign=LabelGeneralTypify).

## Lessons for game seeds

Provably fair games use both tools, for different jobs.

The commitment is `SHA-256(server_seed)`, shown before the bets. A plain hash fits here because nobody needs a key to check it after the seed is revealed. Its strength rests on the seed being long and random, so it cannot be guessed from the hash.

In the common scheme the results come from HMAC-SHA256 with the server seed as the key and the client seed and nonce as the message. A design that used `sha256(server_seed + client_seed + nonce)` would let the holder of one digest compute digests for longer strings while the seed is still secret. Whether that matters depends on what inputs the server accepts, and HMAC removes the question.

The order of commitment, client seed, nonce and reveal is covered in the guide to [server and client seeds with a browser demo](https://labelgeneraltypify.github.io/provably-fair-guide/provably-fair-seed/?utm_source=github&utm_medium=readme&utm_campaign=LabelGeneralTypify). A passing check shows that the inputs were not swapped. It does not change the house edge or make a game profitable. Gambling is for adults (18+). Set a limit before you play and stop when you reach it.

## FAQ

### What is the difference between HMAC and a hash?

A hash is a keyless fingerprint of data. HMAC is a way of using a hash with a secret key, so the output also shows that its author knew the key.

### Is SHA-256 broken because of length extension?

No. The attack uses the documented structure of SHA-256 and finds neither collisions nor preimages. The mistake is using a bare hash where a message authentication code is needed.

### Would sha256(message + key) be safe?

Appending the key blocks this particular trick. It creates a different weakness, since two equal-length messages that collide inside the hash before it reaches the key get the same tag. Use HMAC.

### Which hash functions allow length extension?

MD5, SHA-1, SHA-256 and SHA-512 output their whole internal state, so they do. SHA-224 hides only 32 bits of it, which can be guessed. SHA-384 and SHA-512/256 hide at least 128 bits, and the SHA-3 sponge keeps part of its state out of the output by design.

### Can HMAC-SHA256 be swapped for a plain hash with a long key?

No. The extension works for any key length, because the person extending the message never needs the key bytes, only their count.

## Sources

- [FIPS 180-4, Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) for the padding and the state.
- [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) for HMAC and [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) for the test vectors.

## License

MIT, see [LICENSE](LICENSE). The code is teaching material. In a real service use the `hmac` and `hashlib` modules, and test only systems you own.

Updated 25 December 2026.
