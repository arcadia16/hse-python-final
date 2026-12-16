from pathlib import Path


def check_sources(paths: list[str]) -> bool:
    missing = [p for p in paths if p and not Path(p).is_file()]
    if missing:
        print("Checker: Files not found:")
        for p in missing:
            print(f"  - {p}")
        print("Check files existing in hse-python-final/data/.")
        return False
    return True


def check_apikeys(keys: list[str]) -> bool:
    if not all(keys):
        print("Checker: API keys not set, check your .env!")
    return all(keys)


def preflight(filepaths: list[str], apikeys: list[str]) -> bool:
    return check_sources(filepaths) and check_apikeys(apikeys)
