"""Every alarm type a check can raise can also be shown. 1.48 rc3 raised guarded_change_attention, which the response schema did not
list: from the first such alarm on, the whole list of open problems answered 500."""
import uuid
from datetime import datetime, timezone

from app.schemas.notification import NotificationProblemRead, ProblemType
from app.services import notification_delivery, notification_i18n, notification_service


def _raised() -> list[str]:
    return [problem_type for problem_type, _flag, _check in notification_service._CHECKS]


def test_every_checked_type_is_part_of_the_response_schema():
    assert sorted(set(_raised()) - set(ProblemType.__args__)) == []


def test_every_checked_type_has_a_title_in_both_languages():
    for module in (notification_delivery, notification_i18n):
        with open(module.__file__, encoding="utf-8") as handle:
            source = handle.read()
        assert [problem_type for problem_type in _raised() if f'"{problem_type}"' not in source] == [], module.__name__


def test_a_guarded_change_alarm_can_be_read():
    now = datetime.now(timezone.utc)
    row = NotificationProblemRead(id=uuid.uuid4(), problem_type="guarded_change_attention", status="open", context={}, first_detected_at=now,
                                  last_seen_at=now, resolved_at=None, last_notified_at=None, resolved_notified_at=None)
    assert row.problem_type == "guarded_change_attention"
