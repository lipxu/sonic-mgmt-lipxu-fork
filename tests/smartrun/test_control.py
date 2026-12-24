"""An empty test. All code that its setup and teardown run belongs to the test framework, not to a test file."""

import pytest

pytestmark = [pytest.mark.topology("any")]


def test_control(duthosts):
    pass
