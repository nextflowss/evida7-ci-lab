def total(units):
    """Sum nonnegative integer units in the synthetic lab."""
    if any(type(value) is not int or value < 0 for value in units):
        raise ValueError("expected nonnegative integer units")
    return sum(units)
