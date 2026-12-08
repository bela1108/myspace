class ReplayError(RuntimeError):
    """Raised when a snapshot replay encounters an unsupported operation."""


def _topological_order(root):
    topo = []
    visited = set()

    def build_topo(node):
        if node not in visited:
            visited.add(node)
            for child in node._prev:
                build_topo(child)
            topo.append(node)

    build_topo(root)
    return topo


class Value:
    """A scalar value and the local state needed for reverse-mode AD."""

    def __init__(self, data, _children=(), _op='', _constant=False):
        self._data = data
        self.grad = 0
        self.version = 0
        self._constant = _constant
        self._backward = lambda gradients=None: None
        self._prev = set(_children)
        self._op = _op

    @property
    def data(self):
        return self._data

    @data.setter
    def data(self, value):
        if self._prev and self._data != value:
            raise ValueError(
                "intermediate values are immutable; update parameter or input leaves"
            )
        if self._data != value:
            self._data = value
            self.version += 1

    def update(self, value):
        """Update a parameter or input leaf and advance its version."""
        if self._prev:
            raise ValueError("only leaf values can be updated directly")
        self.data = value
        return self

    def __add__(self, other):
        other = other if isinstance(other, Value) else Value(other, _constant=True)
        out = Value(self.data + other.data, (self, other), '+')

        def _backward(gradients):
            gradients[self] = gradients.get(self, 0.0) + gradients[out]
            gradients[other] = gradients.get(other, 0.0) + gradients[out]

        out._backward = _backward
        return out

    def __mul__(self, other):
        other = other if isinstance(other, Value) else Value(other, _constant=True)
        left_data = self.data
        right_data = other.data
        out = Value(left_data * right_data, (self, other), '*')

        def _backward(gradients):
            gradients[self] = gradients.get(self, 0.0) + right_data * gradients[out]
            gradients[other] = gradients.get(other, 0.0) + left_data * gradients[out]

        out._backward = _backward
        return out

    def __pow__(self, other):
        assert isinstance(other, (int, float)), \
            "only supporting int/float powers for now"
        base_data = self.data
        out = Value(base_data**other, (self,), f'**{other}')
        derivative = other * base_data**(other - 1)

        def _backward(gradients):
            gradients[self] = gradients.get(self, 0.0) + derivative * gradients[out]

        out._backward = _backward
        return out

    def relu(self):
        out = Value(0 if self.data < 0 else self.data, (self,), 'ReLU')
        positive = self.data > 0

        def _backward(gradients):
            gradients[self] = gradients.get(self, 0.0) + positive * gradients[out]

        out._backward = _backward
        return out

    def backward(self, gradients=None):
        topo = _topological_order(self)
        own_gradients = gradients is None
        if own_gradients:
            gradients = {}
        gradients[self] = gradients.get(self, 0.0) + 1
        for node in reversed(topo):
            node._backward(gradients)

        if own_gradients:
            for node in topo:
                if node in gradients:
                    node.grad = gradients[node]
        return gradients

    def leaves(self):
        return [
            node for node in _topological_order(self)
            if not node._prev and not node._constant
        ]

    def __neg__(self):
        return self * -1

    def __radd__(self, other):
        return self + other

    def __sub__(self, other):
        return self + (-other)

    def __rsub__(self, other):
        return other + (-self)

    def __rmul__(self, other):
        return self * other

    def __truediv__(self, other):
        return self * other**-1

    def __rtruediv__(self, other):
        return other * self**-1

    def __repr__(self):
        return f"Value(data={self.data}, grad={self.grad})"


class Snapshot:
    """An immutable record of leaf values and their versions."""

    _next_id = 0

    def __init__(self, leaves=()):
        self.id = Snapshot._next_id
        Snapshot._next_id += 1
        unique_leaves = list(dict.fromkeys(leaves))
        self._leaves = tuple(unique_leaves)
        self._versions = {leaf: leaf.version for leaf in unique_leaves}
        self._data = {leaf: leaf.data for leaf in unique_leaves}

    @classmethod
    def capture(cls, score=None, leaves=()):
        captured = list(leaves)
        if score is not None:
            captured.extend(score.leaves())
        return cls(captured)

    @classmethod
    def from_score(cls, score):
        return cls.capture(score)

    def contains(self, leaf):
        return leaf in self._data

    def value_of(self, leaf):
        if leaf in self._data:
            return self._data[leaf]
        return leaf.data

    def version_of(self, leaf):
        if leaf in self._versions:
            return self._versions[leaf]
        return None

    def is_current(self):
        return all(
            leaf.version == self._versions[leaf]
            and leaf.data == self._data[leaf]
            for leaf in self._leaves
        )

    @property
    def stale(self):
        return not self.is_current()

    def report(self, score):
        return Report(score, self)

    def run(self, forward):
        score = forward(self)
        return Report(score, self)

    def _bound_view(self, topo):
        missing = [node for node in topo
                   if not node._prev and not node._constant and node not in self._data]
        return _BoundSnapshot(self, missing)


class _BoundSnapshot:
    def __init__(self, snapshot, missing_leaves):
        self._snapshot = snapshot
        self._missing = tuple(missing_leaves)

    @property
    def missing_leaves(self):
        return self._missing

    def value_of(self, leaf):
        return self._snapshot.value_of(leaf)


class Explanation:
    """A score explanation bound to one parameter/input snapshot."""

    def __init__(self, score, snapshot, gradients, status='verified', issues=()):
        self.score = score
        self.snapshot = snapshot
        self.gradients = dict(gradients)
        self.status = status
        self.issues = tuple(issues)
        self.pending = status == 'pending'

    @classmethod
    def pending(cls, score, snapshot, issues):
        return cls(score, snapshot, {}, 'pending', issues)

    @property
    def verified(self):
        return self.status == 'verified'

    def gradient_of(self, leaf):
        return self.gradients.get(leaf, 0.0)


class Report:
    """A score and the immutable snapshot required to explain it."""

    def __init__(self, score, snapshot=None):
        if not isinstance(score, Value):
            raise TypeError("score must be a Value")
        if snapshot is None:
            snapshot = Snapshot.capture(score)
        if not isinstance(snapshot, Snapshot):
            raise TypeError("snapshot must be a Snapshot")

        self.score = score
        self.snapshot = snapshot
        self.issues = []
        self._explanation = None

        topo = _topological_order(score)
        bound_view = self.snapshot._bound_view(topo)
        if bound_view.missing_leaves:
            self.issues.append("untraceable leaf was not captured by the snapshot")
        for leaf in self.snapshot._leaves:
            if leaf.version != self.snapshot.version_of(leaf):
                self.issues.append(
                    "snapshot does not match the score's current version"
                )
                break

    @property
    def pending_verification(self):
        return bool(self.issues)

    @property
    def pending(self):
        return self.pending_verification

    def explain(self, replay=True, tolerance=1e-10):
        if self._explanation is not None:
            return self._explanation
        if self.issues:
            self._explanation = Explanation.pending(
                self.score, self.snapshot, self.issues
            )
            return self._explanation

        all_gradients = self.score.backward({})
        gradients = {leaf: all_gradients.get(leaf, 0.0)
                     for leaf in self.score.leaves()}
        del all_gradients
        if replay:
            try:
                replay_score, replay_all_gradients = _replay(self.score, self.snapshot)
            except ReplayError as exc:
                self._explanation = Explanation.pending(
                    self.score,
                    self.snapshot,
                    (str(exc),),
                )
                return self._explanation
            if abs(replay_score - self.score.data) > tolerance:
                self._explanation = Explanation.pending(
                    self.score,
                    self.snapshot,
                    ("replayed score does not match the bound snapshot",),
                )
                return self._explanation
            replay_gradients = {leaf: replay_all_gradients.get(leaf, 0.0)
                                for leaf in self.score.leaves()}
            for leaf, gradient in gradients.items():
                if abs(replay_gradients.get(leaf, 0.0) - gradient) > tolerance:
                    self._explanation = Explanation.pending(
                    self.score,
                    self.snapshot,
                    ("replayed gradient does not match the bound snapshot",),
                    )
                    return self._explanation

        self._explanation = Explanation(self.score, self.snapshot, gradients)
        return self._explanation

    def verify(self, tolerance=1e-10):
        return self.explain(replay=True, tolerance=tolerance)


def _replay(score, snapshot):
    topo = _topological_order(score)
    gradients = {}

    for node in topo:
        if not node._prev:
            if not node._constant and not snapshot.contains(node):
                raise ReplayError("snapshot is missing a leaf required for replay")
            continue

        children = tuple(node._prev)
        if node._op == '+':
            left, right = children
            replay_value = _snapshot_value(left, snapshot)
            replay_value += _snapshot_value(right, snapshot)
        elif node._op == '*':
            left, right = children
            replay_value = _snapshot_value(left, snapshot)
            replay_value *= _snapshot_value(right, snapshot)
        elif node._op == 'ReLU':
            child = children[0]
            child_value = _snapshot_value(child, snapshot)
            replay_value = 0 if child_value < 0 else child_value
        elif node._op.startswith('**'):
            child = children[0]
            exponent = float(node._op[2:])
            replay_value = _snapshot_value(child, snapshot) ** exponent
        else:
            raise ReplayError(
                f"unsupported operation for snapshot replay: {node._op}"
            )

        if replay_value != node.data:
            raise ReplayError(
                "replayed forward value does not match the immutable graph"
            )

    replay_score = _snapshot_value(score, snapshot)

    gradients[score] = 1.0
    for node in reversed(topo):
        if not node._prev:
            continue
        children = tuple(node._prev)
        outgoing = gradients[node]
        if node._op == '+':
            left, right = children
            gradients[left] = gradients.get(left, 0.0) + outgoing
            gradients[right] = gradients.get(right, 0.0) + outgoing
        elif node._op == '*':
            left, right = children
            gradients[left] = (
                gradients.get(left, 0.0)
                + _snapshot_value(right, snapshot) * outgoing
            )
            gradients[right] = (
                gradients.get(right, 0.0)
                + _snapshot_value(left, snapshot) * outgoing
            )
        elif node._op == 'ReLU':
            child = children[0]
            child_value = _snapshot_value(child, snapshot)
            gradients[child] = (
                gradients.get(child, 0.0) + (child_value > 0) * outgoing
            )
        elif node._op.startswith('**'):
            child = children[0]
            exponent = float(node._op[2:])
            child_value = _snapshot_value(child, snapshot)
            derivative = exponent * child_value ** (exponent - 1)
            gradients[child] = gradients.get(child, 0.0) + derivative * outgoing

    return replay_score, gradients


def _snapshot_value(node, snapshot):
    if not node._prev:
        if not node._constant and not snapshot.contains(node):
            raise ReplayError("snapshot is missing a leaf required for replay")
        return snapshot.value_of(node)
    return node.data
