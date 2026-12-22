def total(units):
    """Sum nonnegative integer units in the synthetic lab."""
    if any(type(value) is not int or value < 0 for value in units):
        raise ValueError("expected nonnegative integer units")
    return sum(units)


def remaining(units, used):
    """Return the remaining units after applying a valid usage count."""
    available = total(units)
    if type(used) is not int or not 0 <= used <= available:
        raise ValueError("usage must be a nonnegative integer up to the total")
    return available - used
