"""Helpers de formato y pluralización."""


def n_hallazgos(n):
    n = int(n or 0)
    return f"{n} hallazgo" if n == 1 else f"{n} hallazgos"


def plural(n, singular, plurales=None):
    n = int(n or 0)
    plurales = plurales or (singular + "s")
    return f"{n} {singular if n == 1 else plurales}"
