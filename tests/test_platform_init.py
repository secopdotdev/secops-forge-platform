from __future__ import annotations


def test_platform_package_reexports_all_five_clients():
    from shared.platform import (
        GraphClient, DefenderClient, SentinelClient, ArmClient,
        FalconClient,
    )
    assert GraphClient.__name__ == "GraphClient"
    assert DefenderClient.__name__ == "DefenderClient"
    assert SentinelClient.__name__ == "SentinelClient"
    assert ArmClient.__name__ == "ArmClient"
    assert FalconClient.__name__ == "FalconClient"
