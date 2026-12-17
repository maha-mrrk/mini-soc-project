
from mini_soc.response.playbook import build_playbooks


def test_playbook_registry():

    playbooks = build_playbooks()

    assert len(playbooks) == 3

    assert "ransomware" in playbooks
    assert "phishing_payload" in playbooks
    assert "admin_compromise" in playbooks

    print("PASS | Three playbooks registered")


def test_playbook_structure():

    playbooks = build_playbooks()

    required_phases = {
        "preparation",
        "identification",
        "containment",
        "eradication",
        "recovery",
        "lessons_learned",
    }

    for playbook in playbooks.values():

        phases = {step.phase for step in playbook.steps}

        assert phases == required_phases
        assert len(playbook.steps) == 6

    print("PASS | All playbooks contain six response phases")


def test_playbook_actions():

    playbooks = build_playbooks()

    for playbook in playbooks.values():

        for step in playbook.steps:
            assert step.step_id
            assert step.action
            assert step.description

    print("PASS | All playbook steps are defined")


if __name__ == "__main__":
    test_playbook_registry()
    test_playbook_structure()
    test_playbook_actions()
