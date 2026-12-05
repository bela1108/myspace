from collections import namedtuple, deque, defaultdict

from huey.registry import task_name


BRANCH_SUCCESS = 'success'
BRANCH_ERROR = 'error'

SEVERITY_ERROR = 'error'

ReviewEdge = namedtuple('ReviewEdge', ('source', 'target', 'branch'))
ReviewFinding = namedtuple('ReviewFinding', ('severity', 'code', 'message',
                                             'task', 'edge', 'path'))
ReviewEndpoint = namedtuple('ReviewEndpoint', ('task', 'name', 'allowed',
                                               'reachable_on_error',
                                               'continues', 'paths'))


def _flatten_tasks(tasks):
    if tasks is None:
        return []
    if not isinstance(tasks, (list, tuple, set, frozenset)):
        tasks = (tasks,)

    flattened = []
    for task in tasks:
        if hasattr(task, 'callback') and hasattr(task, 'tasks'):
            flattened.extend(_flatten_tasks(task.tasks))
            flattened.append(task.callback)
        elif hasattr(task, 'tasks') and not hasattr(task, 'on_complete'):
            flattened.extend(_flatten_tasks(task.tasks))
        else:
            flattened.append(task)
    return flattened


def _normalize_names(values):
    names = set()
    for value in values or ():
        if value is None:
            continue
        if hasattr(value, 'task_class'):
            value = value.task_class
        elif hasattr(value, 'on_complete') and hasattr(value, 'on_error'):
            value = type(value)
        if hasattr(value, '__name__'):
            names.add(task_name(value))
        else:
            names.add(str(value))
    return names


def _edge_key(edge):
    return (id(edge.source), id(edge.target), edge.branch)


def _edge_label(edge):
    return '%s --%s--> %s' % (task_name(type(edge.source)), edge.branch,
                              task_name(type(edge.target)))


def _node_id(task):
    return id(task)


class TaskReview(object):
    def __init__(self, registry, roots, external_tasks=None,
                 approved_external_task=None, require_error_callbacks=None):
        self.registry = registry
        self.roots = _flatten_tasks(roots)
        self.external_tasks = _normalize_names(external_tasks)
        if approved_external_task is None:
            self.approved_external_tasks = set()
        else:
            self.approved_external_tasks = _normalize_names(
                (approved_external_task,))
        self.require_error_callbacks = _normalize_names(
            require_error_callbacks)

        self.nodes = {}
        self.edges = []
        self.findings = []
        self._unregistered = set()
        self._build_graph()
        self._find_unregistered_tasks()
        self.cycles = self._find_cycles()
        self._find_missing_error_callbacks()
        self.paths = self._find_paths()
        self.endpoints = self._build_endpoints()
        self.minimum_disabling_edges = self._minimum_cut()
        self._review_endpoints()

    @property
    def allowed(self):
        return not any(finding.severity == SEVERITY_ERROR
                       for finding in self.findings)

    @property
    def rejection_reasons(self):
        return [finding for finding in self.findings
                if finding.severity == SEVERITY_ERROR]

    @property
    def minimum_disabling_edge_count(self):
        return len(self.minimum_disabling_edges)

    def _build_graph(self):
        queue = deque((task, None) for task in self.roots)
        seen_edges = set()

        while queue:
            task, incoming = queue.popleft()
            self.nodes.setdefault(_node_id(task), task)
            if incoming is not None:
                self.edges.append(incoming)

            for branch, callback in (
                    (BRANCH_SUCCESS, task.on_complete),
                    (BRANCH_ERROR, task.on_error)):
                if callback is None:
                    continue
                edge = ReviewEdge(task, callback, branch)
                key = _edge_key(edge)
                if key not in seen_edges:
                    seen_edges.add(key)
                    queue.append((callback, edge))

    def _find_unregistered_tasks(self):
        for task in self.nodes.values():
            name = task_name(type(task))
            if not self.registry.is_registered(name):
                self._unregistered.add(_node_id(task))
                self.findings.append(ReviewFinding(
                    SEVERITY_ERROR,
                    'unregistered_task',
                    'Task %s is not present in the registry.' % name,
                    task, None, None))

    def _find_cycles(self):
        index = 0
        indices = {}
        low_links = {}
        stack = []
        on_stack = set()
        components = []
        adjacency = defaultdict(list)

        for edge in self.edges:
            adjacency[_node_id(edge.source)].append(_node_id(edge.target))

        def visit(node_id):
            nonlocal index
            indices[node_id] = index
            low_links[node_id] = index
            index += 1
            stack.append(node_id)
            on_stack.add(node_id)

            for target_id in adjacency[node_id]:
                if target_id not in indices:
                    visit(target_id)
                    low_links[node_id] = min(low_links[node_id],
                                             low_links[target_id])
                elif target_id in on_stack:
                    low_links[node_id] = min(low_links[node_id],
                                             indices[target_id])

            if low_links[node_id] == indices[node_id]:
                component = []
                while True:
                    target_id = stack.pop()
                    on_stack.remove(target_id)
                    component.append(target_id)
                    if target_id == node_id:
                        break
                components.append(component)

        for node_id in self.nodes:
            if node_id not in indices:
                visit(node_id)

        cyclic = set()
        for component in components:
            if len(component) > 1:
                cyclic.update(component)
            elif component[0] in adjacency[component[0]]:
                cyclic.add(component[0])

        reported = set()
        for node_id in sorted(cyclic, key=lambda value:
                              task_name(type(self.nodes[value]))):
            task = self.nodes[node_id]
            name = task_name(type(task))
            if name in reported:
                continue
            reported.add(name)
            self.findings.append(ReviewFinding(
                SEVERITY_ERROR,
                'late_cycle_configuration',
                'Task %s participates in a callback cycle.' % name,
                task, None, None))
        return sorted((self.nodes[node_id] for node_id in cyclic),
                      key=lambda task: task_name(type(task)))

    def _find_missing_error_callbacks(self):
        if not self.require_error_callbacks:
            return

        reported = set()
        for task in self.nodes.values():
            name = task_name(type(task))
            if (name in self.require_error_callbacks and task.on_error is None
                    and name not in reported):
                reported.add(name)
                self.findings.append(ReviewFinding(
                    SEVERITY_ERROR,
                    'missing_error_callback',
                    'Task %s has no static on_error callback.' % name,
                    task, None, None))

    def _find_paths(self):
        paths = defaultdict(list)
        adjacency = defaultdict(list)
        for edge in self.edges:
            adjacency[_node_id(edge.source)].append(edge)

        def walk(task, path, edge_path, visited, includes_error):
            name = task_name(type(task))
            if name in self.external_tasks:
                paths[_node_id(task)].append((tuple(path), tuple(edge_path),
                                              includes_error))
            node_id = _node_id(task)
            if node_id in visited:
                return

            visited = set(visited)
            visited.add(node_id)
            for edge in adjacency[node_id]:
                walk(edge.target,
                     path + (edge.target,),
                     edge_path + (edge,),
                     visited,
                     includes_error or edge.branch == BRANCH_ERROR)

        for root in self.roots:
            walk(root, (root,), (), set(), False)
        return paths

    def _build_endpoints(self):
        endpoints = {}
        continuations = defaultdict(bool)
        for edge in self.edges:
            target_name = task_name(type(edge.target))
            if target_name not in self.external_tasks:
                continuations[_node_id(edge.source)] = True
        for node_id, route_paths in self.paths.items():
            task = self.nodes[node_id]
            name = task_name(type(task))
            path_tuples = [route[:2] for route in route_paths]
            endpoint = endpoints.get(name)
            if endpoint is None:
                endpoints[name] = ReviewEndpoint(
                    task=task,
                    name=name,
                    allowed=name in self.approved_external_tasks,
                    reachable_on_error=any(route[2]
                                            for route in route_paths),
                    continues=continuations[node_id],
                    paths=path_tuples)
            else:
                endpoints[name] = endpoint._replace(
                    reachable_on_error=endpoint.reachable_on_error or
                    any(route[2] for route in route_paths),
                    continues=endpoint.continues or continuations[node_id],
                    paths=endpoint.paths + path_tuples)
        return [endpoints[name] for name in sorted(endpoints)]

    def _minimum_cut(self):
        if not self.endpoints:
            return []

        endpoint_by_name = {endpoint.name: endpoint
                            for endpoint in self.endpoints}
        forbidden_names = {
            endpoint.name for endpoint in self.endpoints
            if endpoint.reachable_on_error or not endpoint.allowed}
        if not forbidden_names:
            return []

        source = ('source', None)
        sink = ('sink', None)
        residual = defaultdict(lambda: defaultdict(float))
        transitions_by_edge = defaultdict(list)
        preference_base = (len(self.nodes) + 2) * 3 + 3

        for root in self.roots:
            residual[source][(_node_id(root), 0)] = float('inf')

        for edge in self.edges:
            source_id = _node_id(edge.source)
            target_id = _node_id(edge.target)
            for state in (0, 1):
                edge_in = ('edge-in', id(edge), state)
                edge_out = ('edge-out', id(edge), state)
                residual[(source_id, state)][edge_in] = float('inf')
                if edge.branch == BRANCH_SUCCESS:
                    residual[edge_out][(target_id, state)] = float('inf')
                else:
                    residual[edge_out][(target_id, 1)] = float('inf')
                transitions_by_edge[id(edge)].append((edge_in, edge_out))

        for node_id, task in self.nodes.items():
            name = task_name(type(task))
            endpoint = endpoint_by_name.get(name)
            if endpoint is None:
                continue
            if name in forbidden_names and not endpoint.allowed:
                residual[(node_id, 0)][sink] = float('inf')
            if name in forbidden_names and endpoint.reachable_on_error:
                residual[(node_id, 1)][sink] = float('inf')

        depths = {source: 0}
        queue = deque([source])
        while queue:
            node = queue.popleft()
            for target in residual[node]:
                if target not in depths:
                    depths[target] = depths[node] + 1
                    queue.append(target)

        for edge in self.edges:
            for edge_in, edge_out in transitions_by_edge[id(edge)]:
                branch_weight = 1 if edge.branch == BRANCH_ERROR else 2
                depth = preference_base - depths.get(edge_out,
                                                       preference_base)
                residual[edge_in][edge_out] = preference_base + depth * 3 + \
                    branch_weight

        while True:
            parents = {source: None}
            queue = deque([source])
            while queue and sink not in parents:
                node = queue.popleft()
                for target, capacity in residual[node].items():
                    if capacity > 0 and target not in parents:
                        parents[target] = node
                        queue.append(target)

            if sink not in parents:
                break

            bottleneck = float('inf')
            node = sink
            while node != source:
                parent = parents[node]
                bottleneck = min(bottleneck, residual[parent][node])
                node = parent

            node = sink
            while node != source:
                parent = parents[node]
                residual[parent][node] -= bottleneck
                residual[node][parent] += bottleneck
                node = parent

        reachable = {source}
        queue = deque([source])
        while queue:
            node = queue.popleft()
            for target, capacity in residual[node].items():
                if capacity > 0 and target not in reachable:
                    reachable.add(target)
                    queue.append(target)

        cuts = []
        transition_cuts = {
            (edge_in, edge_out): edge
            for edge in self.edges
            for edge_in, edge_out in transitions_by_edge[id(edge)]}
        for cut, edge in transition_cuts.items():
            edge_in, edge_out = cut
            if edge_in in reachable and edge_out not in reachable and \
                    edge not in cuts:
                cuts.append(edge)
        return sorted(cuts, key=lambda edge: (_edge_label(edge),
                                              edge.branch))

    def _review_endpoints(self):
        for endpoint in self.endpoints:
            for task_path, edge_path in endpoint.paths:
                if endpoint.reachable_on_error and any(
                        edge.branch == BRANCH_ERROR for edge in edge_path):
                    self.findings.append(ReviewFinding(
                        SEVERITY_ERROR,
                        'external_failure_branch',
                        'External task %s is reachable from an error branch.' %
                        endpoint.name,
                        endpoint.task, edge_path[-1],
                        (task_path, edge_path)))
                    break

            if not endpoint.allowed:
                self.findings.append(ReviewFinding(
                    SEVERITY_ERROR,
                    'unapproved_external_branch',
                    'External task %s is not approved for publication.' %
                    endpoint.name,
                    endpoint.task, None,
                    endpoint.paths[0] if endpoint.paths else None))

            if endpoint.continues:
                self.findings.append(ReviewFinding(
                    SEVERITY_ERROR,
                    'continuable_external_branch',
                    'External task %s has a continuation callback.' %
                    endpoint.name,
                    endpoint.task, None, None))
