"""A pretend API that signs small messages. It lives inside one Python process."""
import hashlib
import hmac


def naive_tag(key, message):
    return hashlib.sha256(key + message).hexdigest()


def hmac_tag(key, message):
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def parse(message):
    """Read b"a=1&b=2" into a dict. A repeated field takes the last value."""
    pairs = (item.partition(b"=") for item in message.split(b"&"))
    return {name: value for name, _, value in pairs}


class ToyAPI:
    def __init__(self, key, tag_function):
        self._key = key
        self._tag = tag_function

    def issue(self, message):
        return self._tag(self._key, message)

    def accept(self, message, tag):
        """Return the parsed fields if the tag is valid, otherwise None."""
        expected = self._tag(self._key, message)
        if not hmac.compare_digest(expected.encode(), tag.encode()):
            return None
        return parse(message)
