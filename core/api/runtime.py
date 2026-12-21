"""Shared scheduler owned by the application lifespan."""
from ..engine import execute_run
from ..scheduler import Scheduler

scheduler = Scheduler(execute_run)
