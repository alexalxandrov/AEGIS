from ..tentacle import Tentacle

class Subtakeover(Tentacle):
    name = "subtakeover"
    active = True

    def run(self, target: str):
        # This tentacle is disabled for now to avoid import errors.
        return {}
