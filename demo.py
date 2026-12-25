"""Length extension against sha256(key + message), then the same try on HMAC.

Everything runs in this process against a key defined below.
"""
from sha256 import padding, sha256, state_from_digest
from toyapi import ToyAPI, hmac_tag, naive_tag

DEMO_KEY = b"local-demo-key!!"   # the "server" secret; extend() never sees it
MESSAGE = b"user=alice&role=viewer"
SUFFIX = b"&role=admin"


def extend(tag, message, suffix, key_length):
    """Build a longer message and its sha256(key + ...) tag without the key."""
    glue = padding(key_length + len(message))
    processed = key_length + len(message) + len(glue)
    new_tag = sha256(suffix, state_from_digest(bytes.fromhex(tag)), processed)
    return message + glue + suffix, new_tag.hex()


def try_extension(api, tag):
    """The key length is unknown, so try 1..64 against the toy object."""
    for key_length in range(1, 65):
        forged, forged_tag = extend(tag, MESSAGE, SUFFIX, key_length)
        fields = api.accept(forged, forged_tag)
        if fields is not None:
            return key_length, forged, forged_tag, fields
    return None


def main():
    for label, tag_function in (("sha256(key + message)", naive_tag),
                                ("HMAC-SHA256", hmac_tag)):
        api = ToyAPI(DEMO_KEY, tag_function)
        tag = api.issue(MESSAGE)
        print(f"== {label}")
        print(f"issued message : {MESSAGE.decode()}")
        print(f"issued tag     : {tag}")
        result = try_extension(api, tag)
        if result is None:
            print("extension      : rejected for every key length from 1 to 64")
        else:
            key_length, forged, forged_tag, fields = result
            print(f"key length     : {key_length}")
            print(f"forged message : {forged!r}")
            print(f"forged tag     : {forged_tag}")
            print(f"accepted role  : {fields[b'role'].decode()}")
        print()


if __name__ == "__main__":
    main()
