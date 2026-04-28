import pytest
from risk_rules import label_risk, score_transaction


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def base_tx(**overrides):
    """Return a minimal low-risk transaction, overriding any field."""
    tx = {
        "device_risk_score": 10,
        "is_international": 0,
        "amount_usd": 50.0,
        "velocity_24h": 1,
        "failed_logins_24h": 0,
        "prior_chargebacks": 0,
    }
    tx.update(overrides)
    return tx


# ---------------------------------------------------------------------------
# label_risk
# ---------------------------------------------------------------------------

def test_label_risk_low():
    assert label_risk(0) == "low"
    assert label_risk(29) == "low"


def test_label_risk_medium_boundary():
    assert label_risk(30) == "medium"
    assert label_risk(59) == "medium"


def test_label_risk_high_boundary():
    assert label_risk(60) == "high"
    assert label_risk(100) == "high"


# Kept from original suite — thresholds
def test_label_risk_thresholds():
    assert label_risk(10) == "low"
    assert label_risk(35) == "medium"
    assert label_risk(75) == "high"


# ---------------------------------------------------------------------------
# Device risk (Flaw 1 was inverted)
# ---------------------------------------------------------------------------

def test_high_device_risk_adds_score():
    low = score_transaction(base_tx(device_risk_score=10))
    mid = score_transaction(base_tx(device_risk_score=50))
    high = score_transaction(base_tx(device_risk_score=80))
    assert high > mid > low


def test_device_risk_below_threshold_adds_nothing():
    tx = base_tx(device_risk_score=39)
    assert score_transaction(tx) == 0


def test_device_risk_mid_tier_adds_10():
    tx = base_tx(device_risk_score=40)
    assert score_transaction(tx) == 10


def test_device_risk_high_tier_adds_25():
    tx = base_tx(device_risk_score=70)
    assert score_transaction(tx) == 25


# ---------------------------------------------------------------------------
# International flag (Flaw 2 was inverted)
# ---------------------------------------------------------------------------

def test_international_adds_risk():
    domestic = score_transaction(base_tx(is_international=0))
    international = score_transaction(base_tx(is_international=1))
    assert international > domestic


def test_international_adds_15():
    tx = base_tx(is_international=1)
    assert score_transaction(tx) == 15


def test_domestic_adds_nothing():
    tx = base_tx(is_international=0)
    assert score_transaction(tx) == 0


# ---------------------------------------------------------------------------
# Amount
# ---------------------------------------------------------------------------

def test_large_amount_adds_risk():
    tx = base_tx(amount_usd=1200)
    assert score_transaction(tx) >= 25


def test_amount_below_500_adds_nothing():
    tx = base_tx(amount_usd=499)
    assert score_transaction(tx) == 0


def test_amount_mid_tier_adds_10():
    tx = base_tx(amount_usd=500)
    assert score_transaction(tx) == 10


def test_amount_high_tier_adds_25():
    tx = base_tx(amount_usd=1000)
    assert score_transaction(tx) == 25


# ---------------------------------------------------------------------------
# Velocity (Flaw 3 was inverted)
# ---------------------------------------------------------------------------

def test_high_velocity_adds_risk():
    low_v = score_transaction(base_tx(velocity_24h=1))
    mid_v = score_transaction(base_tx(velocity_24h=4))
    high_v = score_transaction(base_tx(velocity_24h=6))
    assert high_v > mid_v > low_v


def test_velocity_below_3_adds_nothing():
    tx = base_tx(velocity_24h=2)
    assert score_transaction(tx) == 0


def test_velocity_mid_tier_adds_5():
    tx = base_tx(velocity_24h=3)
    assert score_transaction(tx) == 5


def test_velocity_high_tier_adds_20():
    tx = base_tx(velocity_24h=6)
    assert score_transaction(tx) == 20


# ---------------------------------------------------------------------------
# Failed logins
# ---------------------------------------------------------------------------

def test_no_failed_logins_adds_nothing():
    tx = base_tx(failed_logins_24h=0)
    assert score_transaction(tx) == 0


def test_failed_logins_mid_tier_adds_10():
    tx = base_tx(failed_logins_24h=2)
    assert score_transaction(tx) == 10


def test_failed_logins_high_tier_adds_20():
    tx = base_tx(failed_logins_24h=5)
    assert score_transaction(tx) == 20


def test_high_failed_logins_adds_more_than_low():
    low = score_transaction(base_tx(failed_logins_24h=1))
    high = score_transaction(base_tx(failed_logins_24h=5))
    assert high > low


# ---------------------------------------------------------------------------
# Prior chargebacks (Flaw 4 was inverted)
# ---------------------------------------------------------------------------

def test_prior_chargebacks_add_risk():
    none = score_transaction(base_tx(prior_chargebacks=0))
    one = score_transaction(base_tx(prior_chargebacks=1))
    two = score_transaction(base_tx(prior_chargebacks=2))
    assert two > one > none


def test_no_prior_chargebacks_adds_nothing():
    tx = base_tx(prior_chargebacks=0)
    assert score_transaction(tx) == 0


def test_one_prior_chargeback_adds_5():
    tx = base_tx(prior_chargebacks=1)
    assert score_transaction(tx) == 5


def test_two_prior_chargebacks_adds_20():
    tx = base_tx(prior_chargebacks=2)
    assert score_transaction(tx) == 20


# ---------------------------------------------------------------------------
# Score clamping
# ---------------------------------------------------------------------------

def test_score_never_below_zero():
    tx = base_tx(
        device_risk_score=0,
        is_international=0,
        amount_usd=1.0,
        velocity_24h=0,
        failed_logins_24h=0,
        prior_chargebacks=0,
    )
    assert score_transaction(tx) >= 0


def test_score_never_above_100():
    tx = base_tx(
        device_risk_score=99,
        is_international=1,
        amount_usd=5000,
        velocity_24h=20,
        failed_logins_24h=10,
        prior_chargebacks=5,
    )
    assert score_transaction(tx) <= 100


# ---------------------------------------------------------------------------
# Combined high-risk profile (worst-case fraudster)
# ---------------------------------------------------------------------------

def test_worst_case_fraudster_scores_high():
    tx = base_tx(
        device_risk_score=85,
        is_international=1,
        amount_usd=1500,
        velocity_24h=8,
        failed_logins_24h=6,
        prior_chargebacks=3,
    )
    assert score_transaction(tx) == 100
    assert label_risk(score_transaction(tx)) == "high"


# ---------------------------------------------------------------------------
# Combined low-risk profile (genuine low-risk customer)
# ---------------------------------------------------------------------------

def test_clean_domestic_low_amount_scores_low():
    tx = base_tx(
        device_risk_score=5,
        is_international=0,
        amount_usd=25,
        velocity_24h=1,
        failed_logins_24h=0,
        prior_chargebacks=0,
    )
    assert score_transaction(tx) == 0
    assert label_risk(0) == "low"


# ---------------------------------------------------------------------------
# Boundary values
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("score,expected", [
    (0, "low"),
    (29, "low"),
    (30, "medium"),
    (59, "medium"),
    (60, "high"),
    (100, "high"),
])
def test_label_risk_all_boundaries(score, expected):
    assert label_risk(score) == expected


@pytest.mark.parametrize("device_score,expected_delta", [
    (0, 0),
    (39, 0),
    (40, 10),
    (69, 10),
    (70, 25),
    (100, 25),
])
def test_device_risk_tiers(device_score, expected_delta):
    tx = base_tx(device_risk_score=device_score)
    assert score_transaction(tx) == expected_delta


@pytest.mark.parametrize("velocity,expected_delta", [
    (0, 0),
    (2, 0),
    (3, 5),
    (5, 5),
    (6, 20),
    (100, 20),
])
def test_velocity_tiers(velocity, expected_delta):
    tx = base_tx(velocity_24h=velocity)
    assert score_transaction(tx) == expected_delta


@pytest.mark.parametrize("amount,expected_delta", [
    (0, 0),
    (499.99, 0),
    (500, 10),
    (999.99, 10),
    (1000, 25),
    (9999, 25),
])
def test_amount_tiers(amount, expected_delta):
    tx = base_tx(amount_usd=amount)
    assert score_transaction(tx) == expected_delta
