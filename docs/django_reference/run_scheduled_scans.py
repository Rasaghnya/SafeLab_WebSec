"""
SafeLab — Django Reference Management Command for Scheduled Scans
File location in a local Django project:
  backend/scans/management/commands/run_scheduled_scans.py

Usage with Windows Task Scheduler or cron (no Celery/Redis required):
  python manage.py run_scheduled_scans

Usage with Celery Beat:
  Call execute_due_schedules() from a @shared_task every minute.
"""

from __future__ import annotations

from datetime import timedelta
from django.core.management.base import BaseCommand
from django.utils import timezone


def compute_next_run(frequency: str, run_hour_utc: int, day_of_week: int | None, now=None):
    now = now or timezone.now()
    candidate = now.replace(hour=max(0, min(23, run_hour_utc)), minute=0, second=0, microsecond=0)

    if frequency == "daily":
        if candidate <= now:
            candidate += timedelta(days=1)
        return candidate

    target_weekday = 0 if day_of_week is None else (day_of_week % 7)
    delta_days = (target_weekday - candidate.weekday()) % 7
    if delta_days == 0 and candidate <= now:
        delta_days = 7
    return candidate + timedelta(days=delta_days)


class Command(BaseCommand):
    help = "Executes any enabled daily or weekly SafeLab ScanSchedule records that are due."

    def handle(self, *args, **options):
        # Import your Django models & assessment engine here:
        # from scans.models import ScanSchedule
        # from scanner.assessment_engine import run_scan_for_schedule
        #
        # now = timezone.now()
        # due_schedules = ScanSchedule.objects.filter(enabled=True, next_run_at__lte=now)
        # launched = 0
        # for schedule in due_schedules:
        #     scan = run_scan_for_schedule(schedule)
        #     schedule.last_run_at = now
        #     schedule.last_scan = scan
        #     schedule.next_run_at = compute_next_run(
        #         schedule.frequency, schedule.run_hour_utc, schedule.day_of_week, now
        #     )
        #     schedule.save(update_fields=["last_run_at", "last_scan", "next_run_at"])
        #     launched += 1
        # self.stdout.write(self.style.SUCCESS(f"Launched {launched} scheduled scan(s)."))
        self.stdout.write("Reference command ready. Connect ScanSchedule model to execute due scans.")
