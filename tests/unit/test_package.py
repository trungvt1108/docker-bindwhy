from importlib.metadata import distribution

import bindwhy


def test_console_aliases():
    dist = distribution("docker-bindwhy")
    assert bindwhy.__version__ == dist.version
    assert {e.name: e.value for e in dist.entry_points} == dict.fromkeys(
        ["bindwhy", "docker-bindwhy"], "bindwhy.cli:main"
    )
