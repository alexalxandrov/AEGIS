from ..tentacle import Tentacle

class Typosquat(Tentacle):
    name = "typosquat"
    active = False

    def run(self, conn, asset):
        # This tentacle is disabled for now to avoid import errors.
        return []
