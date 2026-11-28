"""Validate the input binding on a retained historical interpretation."""
from p4.contracts import digest


def binding(case_id, objective, evidence, native):
    revision = evidence['revision']
    measurement = digest(evidence)
    if native is not None and (native.get('case_id') != case_id or native.get('revision') != revision or
                               native.get('measurement_digest') != measurement):
        raise ValueError('The native receipt does not belong to this case and measurement.')
    return dict(case_id=case_id, revision=revision, objective_digest=digest(objective), measurement_digest=measurement,
                native_digest=digest(native) if native is not None else None)
