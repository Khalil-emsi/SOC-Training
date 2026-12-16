"""Walk the main branches of each shipped scenario (spec §7: one test per scenario YAML)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.engine.clock import ManualClock
from app.engine.incident import IncidentStatus
from app.engine.review import review
from app.engine.schema import Effect, Outcome, Scenario
from app.engine.state_machine import Engine


def _advance(engine: Engine, clock: ManualClock, minutes: float) -> None:
    clock.advance(timedelta(minutes=minutes))
    engine.tick()


def test_every_scenario_has_hints_and_a_playbook(scenarios: dict[str, Scenario]) -> None:
    for scenario in scenarios.values():
        assert len(scenario.hints) >= 3, scenario.id
        assert scenario.playbook, scenario.id


# ====================================================================== ssh-bruteforce-01

SSH = "ssh-bruteforce-01"


class TestSshBruteforce:
    def test_ignored_ends_in_breach(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(SSH)
        _advance(engine, clock, 12 + 8 + 15 + 20)
        inc = engine.get(inc.id)
        assert inc.status is IncidentStatus.ENDED
        assert inc.outcome is Outcome.BREACH
        assert inc.damage == 80
        assert [a.severity for a in inc.alerts] == ["P3", "P2", "P1"]

    def test_block_ip_makes_attacker_rotate(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(SSH)
        engine.act(inc.id, "block_ip", "185.220.101.14", "brute force source")
        engine.act(inc.id, "block_ip", "45.155.205.99", "second source appeared")
        inc = engine.get(inc.id)
        assert inc.outcome is Outcome.SUCCESS
        assert inc.score == 2

    def test_ideal_response_in_initial_access(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(SSH)
        _advance(engine, clock, 13)  # the login has succeeded
        blocked = engine.act(inc.id, "block_ip", "185.220.101.14", "block source")
        assert blocked.effect is Effect.NO_EFFECT
        engine.act(inc.id, "disable_account", "deploy", "compromised")
        engine.act(inc.id, "kill_sessions", "deploy", "kill attacker session")
        inc = engine.get(inc.id)
        assert inc.outcome is Outcome.SUCCESS
        assert inc.damage == 20
        assert inc.business_impact == 0

    def test_isolating_web_server_works_but_costs_business(
        self, engine: Engine, clock: ManualClock
    ) -> None:
        inc = engine.start(SSH)
        engine.act(inc.id, "isolate_host", "srv-web-02", "under attack")
        _advance(engine, clock, 1)
        inc = engine.get(inc.id)
        assert inc.outcome is Outcome.SUCCESS
        assert inc.business_impact == 20

    def test_rushed_reimage_causes_reinfection(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(SSH)
        _advance(engine, clock, 21)  # persistence planted
        engine.act(inc.id, "reimage_host", "srv-web-02", "wipe it")
        _advance(engine, clock, 10)
        inc = engine.get(inc.id)
        assert inc.status is IncidentStatus.HALTED
        assert inc.hidden["evidence_lost"] is True
        _advance(engine, clock, 120)
        inc = engine.get(inc.id)
        assert inc.status is IncidentStatus.ACTIVE
        assert inc.current_state == "initial_access"  # the attacker logs back in

    def test_scoped_response_in_persistence(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(SSH)
        _advance(engine, clock, 21)
        engine.act(inc.id, "collect_forensics", "srv-web-02", "scope before rebuild")
        _advance(engine, clock, 5)
        assert engine.get(inc.id).revealed == ["authorized_keys", "cron_job"]
        engine.act(inc.id, "disable_account", "deploy", "compromised")
        engine.act(inc.id, "kill_sessions", "deploy", "kill sessions")
        inc = engine.get(inc.id)
        assert inc.outcome is Outcome.SUCCESS
        engine.act(inc.id, "reimage_host", "srv-web-02", "remove the key and the cron job")
        _advance(engine, clock, 180)
        assert engine.get(inc.id).outcome is Outcome.SUCCESS  # no reinfection

    @pytest.mark.parametrize("minutes", [21, 36])  # persistence, lateral movement
    def test_what_is_left_behind_lets_the_attacker_back_in(
        self, engine: Engine, clock: ManualClock, minutes: int
    ) -> None:
        inc = engine.start(SSH)
        _advance(engine, clock, minutes)
        engine.act(inc.id, "disable_account", "deploy", "compromised")
        engine.act(inc.id, "kill_sessions", "deploy", "kill sessions")
        engine.act(inc.id, "close_true_positive", note="the attacker is out")
        _advance(engine, clock, 121)
        inc = engine.get(inc.id)
        assert (inc.status, inc.current_state) == (IncidentStatus.ACTIVE, "reentry")
        assert (inc.alerts[-1].severity, inc.alerts[-1].source) == ("P1", "srv-web-02")

        engine.open(inc.id)
        engine.act(inc.id, "reimage_host", "srv-web-02", "remove the way back in")
        _advance(engine, clock, 10)
        assert engine.get(inc.id).outcome is Outcome.SUCCESS
        _advance(engine, clock, 600)
        assert engine.get(inc.id).outcome is Outcome.SUCCESS  # for good, this time

    def test_cleaning_up_after_containment(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(SSH)
        _advance(engine, clock, 36)
        engine.act(inc.id, "disable_account", "deploy", "compromised")
        engine.act(inc.id, "kill_sessions", "deploy", "kill sessions")
        engine.act(inc.id, "collect_forensics", "srv-web-02", "what did they leave")
        _advance(engine, clock, 5)
        assert engine.get(inc.id).revealed == ["authorized_keys", "cron_job"]
        engine.act(inc.id, "reimage_host", "srv-web-02", "remove it")
        _advance(engine, clock, 600)
        inc = engine.get(inc.id)
        assert inc.outcome is Outcome.SUCCESS
        assert "evidence_lost" not in inc.hidden

    def test_nothing_to_clean_up_if_nobody_got_in(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(SSH)
        engine.act(inc.id, "disable_account", "deploy", "stop the guessing")
        engine.act(inc.id, "reimage_host", "srv-web-02", "just in case")
        _advance(engine, clock, 600)
        inc = engine.get(inc.id)
        assert inc.outcome is Outcome.SUCCESS
        assert inc.actions[1].rule is None

    def test_kill_without_forensics_leaves_persistence(
        self, engine: Engine, clock: ManualClock
    ) -> None:
        inc = engine.start(SSH)
        _advance(engine, clock, 21)
        engine.act(inc.id, "kill_sessions", "deploy", "kill")
        engine.act(inc.id, "disable_account", "deploy", "disable")
        inc = engine.get(inc.id)
        assert inc.status is IncidentStatus.HALTED
        assert inc.hidden["hidden_persistence"] is True

    def test_forensics_still_finds_persistence_after_the_attacker_moved_on(
        self, engine: Engine, clock: ManualClock
    ) -> None:
        inc = engine.start("ssh-bruteforce-01")
        clock.advance(timedelta(minutes=34))  # persistence, about to move on
        engine.act(inc.id, "collect_forensics", "srv-web-02", "scope the host")
        clock.advance(timedelta(minutes=5))
        engine.tick()
        state = engine.get(inc.id)
        assert state.current_state == "lateral_movement"
        assert state.revealed == ["authorized_keys", "cron_job"]

    def test_lateral_movement_isolating_wrong_host(
        self, engine: Engine, clock: ManualClock
    ) -> None:
        inc = engine.start(SSH)
        _advance(engine, clock, 36)  # attacker on srv-app-01
        engine.act(inc.id, "isolate_host", "srv-web-02", "isolate first host")
        _advance(engine, clock, 1)
        inc = engine.get(inc.id)
        assert inc.actions[0].effect is Effect.NO_EFFECT
        assert inc.status is IncidentStatus.ACTIVE
        engine.act(inc.id, "isolate_host", "srv-app-01", "isolate pivot")
        _advance(engine, clock, 1)
        assert engine.get(inc.id).status is IncidentStatus.HALTED

    @pytest.mark.parametrize("action", ["close_false_positive", "close_benign_true_positive"])
    def test_closing_as_harmless_continues_silently(
        self, engine: Engine, clock: ManualClock, action: str
    ) -> None:
        inc = engine.start(SSH)
        record = engine.act(inc.id, action, note="probably a scanner")
        assert record.score == -3
        _advance(engine, clock, 60)
        assert engine.get(inc.id).outcome is Outcome.BREACH


# ====================================================================== backup-false-positive-01

BACKUP = "backup-false-positive-01"


class TestBackupFalsePositive:
    @pytest.mark.parametrize("action", ["close_benign_true_positive", "close_false_positive"])
    def test_correct_close(self, engine: Engine, clock: ManualClock, action: str) -> None:
        inc = engine.start(BACKUP)
        record = engine.act(inc.id, action, note="scheduled backup to vault")
        assert record.score == 5
        _advance(engine, clock, 60)
        inc = engine.get(inc.id)
        assert inc.outcome is Outcome.BENIGN
        assert inc.business_impact == 0

    def test_isolating_backup_server_is_an_outage(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(BACKUP)
        engine.act(inc.id, "isolate_host", "srv-backup-01", "exfil?")
        _advance(engine, clock, 1)
        inc = engine.get(inc.id)
        assert inc.actions[0].effect is Effect.BUSINESS_OUTAGE
        assert inc.business_impact == 25
        assert inc.score == -3

    def test_blocking_backup_provider(self, engine: Engine) -> None:
        inc = engine.start(BACKUP)
        record = engine.act(inc.id, "block_ip", "198.51.100.20", "unknown destination")
        assert record.business_impact == 15

    def test_ignored_ends_benign(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(BACKUP)
        _advance(engine, clock, 50)
        inc = engine.get(inc.id)
        assert inc.outcome is Outcome.BENIGN
        assert inc.damage == 0


# ====================================================================== phishing-mailbox-01

PHISHING = "phishing-mailbox-01"
EMAIL, SECOND_EMAIL = "m-48213-7c1e", "m-48377-b20d"
VICTIM = "d.moreau"


class TestPhishing:
    def throw_out(self, engine: Engine, incident_id: str, how: str = "reset_password") -> None:
        engine.act(incident_id, how, VICTIM, "stolen password")
        engine.act(incident_id, "kill_sessions", VICTIM, "attacker is signed in")

    def test_ignored_ends_in_fraud(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(PHISHING)
        _advance(engine, clock, 10 + 10 + 15 + 20)
        inc = engine.get(inc.id)
        assert (inc.outcome, inc.damage) == (Outcome.BREACH, 80)
        assert [a.severity for a in inc.alerts] == ["P3", "P2", "P2", "P1"]

    def test_removing_the_email_in_time(self, engine: Engine, clock: ManualClock) -> None:
        inc = engine.start(PHISHING)
        blocked = engine.act(inc.id, "block_domain", "halcyon-password.example", "fake page")
        assert blocked.score == 2
        assert engine.get(inc.id).status is IncidentStatus.ACTIVE  # it works at home
        engine.act(inc.id, "quarantine_email", EMAIL, "phishing")
        inc = engine.get(inc.id)
        assert (inc.outcome, inc.damage) == (Outcome.SUCCESS, 0)

    @pytest.mark.parametrize(("how", "impact"), [("reset_password", 0), ("disable_account", 5)])
    def test_throwing_the_attacker_out_early(
        self, engine: Engine, clock: ManualClock, how: str, impact: int
    ) -> None:
        inc = engine.start(PHISHING)
        _advance(engine, clock, 12)
        late = engine.act(inc.id, "quarantine_email", EMAIL, "phishing")
        assert (late.effect, late.score) == (Effect.NO_EFFECT, 1)
        self.throw_out(engine, inc.id, how)
        engine.act(inc.id, "close_true_positive", note="the attacker is out")
        inc = engine.get(inc.id)
        assert (inc.outcome, inc.business_impact) == (Outcome.SUCCESS, impact)
        result = review(inc, engine.scenario_of(inc))
        assert result is not None
        done = {s.do.split()[0]: s.done for s in result.steps if s.done is not None}
        assert done == {"Quarantine": True, "Block": False, "Reset": True}  # either way counts

    @pytest.mark.parametrize("minutes", [21, 36])  # foothold, internal phishing
    def test_the_connected_app_is_a_way_back_in(
        self, engine: Engine, clock: ManualClock, minutes: int
    ) -> None:
        inc = engine.start(PHISHING)
        _advance(engine, clock, minutes)
        self.throw_out(engine, inc.id)
        assert engine.get(inc.id).status is IncidentStatus.HALTED
        _advance(engine, clock, 121)
        inc = engine.get(inc.id)
        assert (inc.current_state, inc.alerts[-1].severity) == ("reentry", "P1")
        self.throw_out(engine, inc.id)
        assert engine.get(inc.id).status is IncidentStatus.ACTIVE  # the app needs no password
        engine.act(inc.id, "revoke_tokens", VICTIM, "unknown app")
        assert engine.get(inc.id).outcome is Outcome.SUCCESS

    @pytest.mark.parametrize("app_first", [True, False])
    def test_complete_response_after_the_foothold(
        self, engine: Engine, clock: ManualClock, app_first: bool
    ) -> None:
        inc = engine.start(PHISHING)
        _advance(engine, clock, 21)
        if app_first:
            engine.act(inc.id, "revoke_tokens", VICTIM, "unknown app")
            assert engine.get(inc.id).status is IncidentStatus.ACTIVE
        self.throw_out(engine, inc.id)
        if not app_first:
            engine.act(inc.id, "revoke_tokens", VICTIM, "unknown app")
        assert engine.get(inc.id).outcome is Outcome.SUCCESS
        _advance(engine, clock, 600)
        assert engine.get(inc.id).outcome is Outcome.SUCCESS  # for good

    def test_both_emails_can_be_removed_afterwards(
        self, engine: Engine, clock: ManualClock
    ) -> None:
        inc = engine.start(PHISHING)
        _advance(engine, clock, 36)
        engine.act(inc.id, "revoke_tokens", VICTIM, "unknown app")
        self.throw_out(engine, inc.id)
        for email in (EMAIL, SECOND_EMAIL):
            assert engine.act(inc.id, "quarantine_email", email, "remove it").score == 1
            assert engine.act(inc.id, "quarantine_email", email, "again").score == 0

    def test_the_computer_has_nothing_to_do_with_it(
        self, engine: Engine, clock: ManualClock
    ) -> None:
        inc = engine.start(PHISHING)
        _advance(engine, clock, 12)
        engine.act(inc.id, "isolate_host", "ws-sales-01", "opened the link")
        _advance(engine, clock, 1)
        inc = engine.get(inc.id)
        assert (inc.status, inc.business_impact) == (IncidentStatus.ACTIVE, 5)
