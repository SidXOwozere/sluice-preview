def finding_site(finding):
    """Bind the finding to the type of source evidence its scanner actually supplied."""
    path, line = finding['path'], finding.get('line')
    if not path.endswith('.py') or type(line) is not int or line < 1:
        return None
    if finding.get('callable'):
        return (path, line, 'callable', finding['callable'])
    if finding.get('eval_span'):
        return (path, line, 'eval', *finding['eval_span'])
    if finding.get('whole_line'):
        return (path, line, 'line')
    return None


def has_operand_proof(checked, witness):
    if not checked or not witness:
        return False
    selected = checked.get('selected', {})
    roles = selected.get('expression_roles')
    proof = checked.get('operand_observation') or {}
    return bool(roles and proof.get('binding_version') == 3 and proof.get('roles') == roles
                and checked.get('collected_id') == witness.get('native_id')
                and all(selected.get(k) == v for k, v in witness.items())
                and any(role == 'asserted operand' and path == witness.get('method_path') and at == roles['call']
                        for role, path, at, count in proof.get('calls', []) if count >= 1))
