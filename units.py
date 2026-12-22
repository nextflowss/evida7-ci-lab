def total(units):
    """Sum nonnegative integer units in the synthetic lab."""
    result = 0
    for value in units:
        if type(value) is not int or value < 0:
            raise ValueError("expected nonnegative integer units")
        result += value
    return result
