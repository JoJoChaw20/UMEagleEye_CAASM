"""Shared test setup. (The Nmap fixtures went with the Nmap stage in 8b.)"""

import pytest


@pytest.fixture(autouse=True)
def _main_service_instance():
    """Each test starts as the main agent: a ServiceHost("x") made by one test sets the process's
    service instance (machine.set_service_instance), which would otherwise leak into the next."""
    from eagleeye import machine
    machine.set_service_instance("")
    yield
    machine.set_service_instance("")
