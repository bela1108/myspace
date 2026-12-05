"""Demonstrate read-only approval attribution for a final JSON Patch."""

import json

import jsonpatch


APPROVALS = [
    jsonpatch.Approval('alice', ['/services/api', '/shared']),
    jsonpatch.Approval('bob', ['/services/worker', '/shared']),
    jsonpatch.Approval('carol', ['/audit']),
]

PATCH = jsonpatch.JsonPatch([
    {'op': 'test', 'path': '/services/api/timeout', 'value': 30},
    {'op': 'replace', 'path': '/services/api/timeout', 'value': 20},
    {'op': 'move', 'from': '/services/api/legacy',
     'path': '/services/worker/legacy'},
    {'op': 'copy', 'from': '/services/api/token', 'path': '/audit/token'},
    {'op': 'replace', 'path': '/shared/flag', 'value': True},
    {'op': 'remove', 'path': '/audit/old'},
    {'op': 'test', 'path': '/services/worker/status', 'value': 'ready'},
])


def main():
    report = jsonpatch.analyze_attribution(PATCH, APPROVALS)

    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))

    assert report.operations[0].operation == 'test'
    assert not report.operations[0].modifies
    assert report.operations[2].candidates == (('alice', 'bob'),)
    assert report.operations[3].candidates == (('alice', 'carol'),)
    assert report.operations[4].candidates == (('alice',), ('bob',))
    assert all(operation.index != 2
               for operation in report.for_approver('alice').independent)
    assert 2 in [operation.index
                 for operation in report.for_approver('alice').joint]


if __name__ == '__main__':
    main()
