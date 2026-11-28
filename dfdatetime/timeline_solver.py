"""Offline event timeline solver.

Merges date ranges, semantic null values and direct precedence testimony
into a single ordering constraint graph. The solver determines whether the
merged observations are consistent, derives the observation set that is
sufficient to demonstrate a contradiction, and sorts the events while
preserving multiple allowed choices for events with overlapping date ranges.
"""

from dfdatetime import semantic_time


class TimelineEvent:
    """An event placed on the timeline.

    Attributes:
      end (DateTimeValues): end of the date range of the event, a semantic
          time such as "Not set", or None if not set.
      name (str): name of the event.
      start (DateTimeValues): start of the date range of the event, a semantic
          time such as "Not set", or None if not set.
    """

    def __init__(self, name, start=None, end=None):
        """Initializes a timeline event.

        Args:
          name (str): name of the event.
          start (Optional[DateTimeValues]): start of the date range of the
              event, a semantic time such as "Not set", or None if not set.
          end (Optional[DateTimeValues]): end of the date range of the event,
              a semantic time such as "Not set", or None if not set.
        """
        super().__init__()
        self.end = end
        self.name = name
        self.start = start


class OrderingFact:
    """A single observation that one event must precede another.

    Attributes:
      after (str): name of the event that must come later.
      before (str): name of the event that must come earlier.
      origin (str): origin of the observation, either "date-range" for an
          observation derived from the date ranges of the events or
          "testimony" for a direct precedence testimony.
      source (str): source of the observation, such as the reviewer group
          that provided the testimony.
    """

    ORIGIN_DATE_RANGE = "date-range"
    ORIGIN_TESTIMONY = "testimony"

    def __init__(self, before, after, origin, source=None):
        """Initializes an ordering fact.

        Args:
          before (str): name of the event that must come earlier.
          after (str): name of the event that must come later.
          origin (str): origin of the observation.
          source (Optional[str]): source of the observation.
        """
        super().__init__()
        self.after = after
        self.before = before
        self.origin = origin
        self.source = source


class TimelineContradiction:
    """A contradiction found in the merged observations.

    The facts form a cycle of ordering observations, which is the minimal
    observation set sufficient to demonstrate the contradiction.

    Attributes:
      facts (tuple[OrderingFact]): ordering facts that form the cycle.
    """

    def __init__(self, facts):
        """Initializes a timeline contradiction.

        Args:
          facts (list[OrderingFact]): ordering facts that form the cycle.
        """
        super().__init__()
        self.facts = tuple(facts)

    @property
    def events(self):
        """tuple[str]: names of the events involved in the contradiction."""
        return tuple(fact.before for fact in self.facts)

    @property
    def testimonies(self):
        """tuple[OrderingFact]: hand-written testimonies in the cycle."""
        return tuple(
            fact for fact in self.facts
            if fact.origin == OrderingFact.ORIGIN_TESTIMONY)


class SolveResult:
    """Result of solving the merged observations.

    Attributes:
      allowed_positions (dict[str, tuple[int, int]]): earliest and latest
          position, inclusive and zero-based, each event can take in a
          consistent ordering, or None if the observations contradict.
      contradictions (tuple[TimelineContradiction]): contradictions found
          in the merged observations.
      layers (tuple[frozenset[str]]): events grouped by the earliest position
          they can take, where events in the same layer are allowed choices
          for the same position, or None if the observations contradict.
    """

    def __init__(self, contradictions, layers, allowed_positions):
        """Initializes a solve result.

        Args:
          contradictions (list[TimelineContradiction]): contradictions found
              in the merged observations.
          layers (Optional[list[frozenset[str]]]): events grouped by the
              earliest position they can take.
          allowed_positions (Optional[dict[str, tuple[int, int]]]): earliest
              and latest position each event can take.
        """
        super().__init__()
        self.allowed_positions = allowed_positions
        self.contradictions = tuple(contradictions)
        self.layers = None if layers is None else tuple(layers)

    @property
    def is_consistent(self):
        """bool: True if the merged observations are consistent."""
        return not self.contradictions


class TimelineSolver:
    """Offline solver that merges timeline observations."""

    def __init__(self):
        """Initializes a timeline solver."""
        super().__init__()
        self._events = {}
        self._testimonies = []

    def _derive_date_range_facts(self):
        """Derives ordering facts from the date ranges of the events.

        Events with a semantic null value, such as a semantic time of
        "Not set", or an unset date range bound do not contribute ordering
        facts for the corresponding bound.

        Returns:
          list[OrderingFact]: ordering facts derived from the date ranges.
        """
        facts = []
        events = list(self._events.values())
        for first_event in events:
            if self._is_semantic_null(first_event.end):
                continue
            for second_event in events:
                if first_event is second_event:
                    continue
                if self._is_semantic_null(second_event.start):
                    continue
                try:
                    is_before = first_event.end < second_event.start
                except (TypeError, ValueError):
                    continue
                if is_before:
                    facts.append(OrderingFact(
                        first_event.name, second_event.name,
                        OrderingFact.ORIGIN_DATE_RANGE))
        return facts

    def _extract_cycle(self, nodes, adjacency):
        """Extracts the shortest cycle within a set of nodes.

        Args:
          nodes (set[str]): names of the events the cycle is limited to.
          adjacency (dict[str, set[str]]): names of events that must come
              later, per event name.

        Returns:
            list[str]: names of the events that form the shortest cycle,
                where the first and last name are the same, or None if no
                cycle was found.
        """
        shortest_cycle = None
        for start in sorted(nodes):
            queue = [(start, [start])]
            visited = set()
            while queue:
                node, path = queue.pop(0)
                if shortest_cycle is not None and len(path) >= len(
                        shortest_cycle):
                    continue
                for successor in sorted(adjacency.get(node, ())):
                    if successor not in nodes:
                        continue
                    if successor == start:
                        cycle = path + [start]
                        if shortest_cycle is None or len(cycle) < len(
                                shortest_cycle):
                            shortest_cycle = cycle
                    elif successor not in visited:
                        visited.add(successor)
                        queue.append((successor, path + [successor]))
        return shortest_cycle

    def _find_strongly_connected_components(self, adjacency):
        """Finds the strongly connected components of the ordering graph.

        Args:
          adjacency (dict[str, set[str]]): names of events that must come
              later, per event name.

        Returns:
          list[list[str]]: strongly connected components of the graph.
        """
        components = []
        index_by_name = {}
        low_link_by_name = {}
        on_stack = set()
        stack = []
        next_index = [0]

        def strong_connect(name):
            index_by_name[name] = next_index[0]
            low_link_by_name[name] = next_index[0]
            next_index[0] += 1
            stack.append(name)
            on_stack.add(name)

            for successor in sorted(adjacency.get(name, ())):
                if successor not in index_by_name:
                    strong_connect(successor)
                    low_link_by_name[name] = min(
                        low_link_by_name[name], low_link_by_name[successor])
                elif successor in on_stack:
                    low_link_by_name[name] = min(
                        low_link_by_name[name], index_by_name[successor])

            if low_link_by_name[name] == index_by_name[name]:
                component = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == name:
                        break
                components.append(component)

        for name in sorted(adjacency):
            if name not in index_by_name:
                strong_connect(name)

        return components

    def _is_semantic_null(self, date_time_value):
        """Determines if a date time value is a semantic null value.

        Args:
          date_time_value (DateTimeValues): date time value to check.

        Returns:
          bool: True if the value is not set or is a semantic time, such as
              "Never" or "Not set".
        """
        return date_time_value is None or isinstance(
            date_time_value, semantic_time.SemanticTime)

    def _layered_sort(self, adjacency):
        """Sorts the events, preserving allowed choices per position.

        Args:
          adjacency (dict[str, set[str]]): names of events that must come
              later, per event name.

        Returns:
          tuple[list[frozenset[str]], dict[str, tuple[int, int]]]: events
              grouped by the earliest position they can take, where events
              in the same layer are allowed choices for the same position,
              and the earliest and latest position, inclusive and
              zero-based, each event can take.
        """
        remaining = set(adjacency)
        layers = []
        while remaining:
            layer = frozenset(
                name for name in remaining
                if not any(
                    predecessor in remaining
                    for predecessor in self._predecessors(adjacency, name)))
            if not layer:
                return None, None
            layers.append(layer)
            remaining -= layer

        number_of_events = len(adjacency)
        allowed_positions = {}
        for name in adjacency:
            ancestors = self._transitive_predecessors(adjacency, name)
            descendants = self._transitive_successors(adjacency, name)
            earliest = len(ancestors)
            latest = number_of_events - 1 - len(descendants)
            allowed_positions[name] = (earliest, latest)

        return layers, allowed_positions

    def _predecessors(self, adjacency, name):
        """Determines the events that must precede an event.

        Args:
          adjacency (dict[str, set[str]]): names of events that must come
              later, per event name.
          name (str): name of the event.

        Yields:
          str: name of an event that must precede the event.
        """
        for before, afters in adjacency.items():
            if name in afters:
                yield before

    def _transitive_predecessors(self, adjacency, name):
        """Determines all events that must directly or indirectly precede.

        Args:
          adjacency (dict[str, set[str]]): names of events that must come
              later, per event name.
          name (str): name of the event.

        Returns:
          set[str]: names of the events that must precede the event.
        """
        ancestors = set()
        queue = list(self._predecessors(adjacency, name))
        while queue:
            predecessor = queue.pop()
            if predecessor in ancestors:
                continue
            ancestors.add(predecessor)
            queue.extend(self._predecessors(adjacency, predecessor))
        return ancestors

    def _transitive_successors(self, adjacency, name):
        """Determines all events that must directly or indirectly follow.

        Args:
          adjacency (dict[str, set[str]]): names of events that must come
              later, per event name.
          name (str): name of the event.

        Returns:
          set[str]: names of the events that must follow the event.
        """
        descendants = set()
        queue = list(adjacency.get(name, ()))
        while queue:
            successor = queue.pop()
            if successor in descendants:
                continue
            descendants.add(successor)
            queue.extend(adjacency.get(successor, ()))
        return descendants

    def add_event(self, name, start=None, end=None):
        """Adds an event to the timeline.

        Args:
          name (str): name of the event.
          start (Optional[DateTimeValues]): start of the date range of the
              event, a semantic time such as "Not set", or None if not set.
          end (Optional[DateTimeValues]): end of the date range of the event,
              a semantic time such as "Not set", or None if not set.

        Returns:
          TimelineEvent: the event that was added.

        Raises:
          ValueError: if an event with the same name was already added.
        """
        if name in self._events:
            raise ValueError(f"Event with name: {name!s} already exists.")
        event = TimelineEvent(name, start=start, end=end)
        self._events[name] = event
        return event

    def add_testimony(self, before, after, source=None):
        """Adds a direct precedence testimony.

        Args:
          before (str): name of the event that must come earlier.
          after (str): name of the event that must come later.
          source (Optional[str]): source of the testimony, such as the
              reviewer group that provided it.

        Raises:
          ValueError: if either event is unknown or the events are the same.
        """
        if before not in self._events:
            raise ValueError(f"Unknown event with name: {before!s}.")
        if after not in self._events:
            raise ValueError(f"Unknown event with name: {after!s}.")
        if before == after:
            raise ValueError("An event cannot precede itself.")
        self._testimonies.append(OrderingFact(
            before, after, OrderingFact.ORIGIN_TESTIMONY, source=source))

    def remove_testimony(self, before, after):
        """Removes a direct precedence testimony.

        Args:
          before (str): name of the event that must come earlier.
          after (str): name of the event that must come later.

        Returns:
          bool: True if a testimony was removed.
        """
        for index, fact in enumerate(self._testimonies):
            if fact.before == before and fact.after == after:
                del self._testimonies[index]
                return True
        return False

    def solve(self):
        """Solves the merged observations.

        Returns:
          SolveResult: result of solving the merged observations, containing
              the contradictions found, or, if the observations are
              consistent, the events sorted such that events with
              overlapping date ranges keep multiple allowed choices.
        """
        fact_by_edge = {}
        for fact in self._derive_date_range_facts():
            fact_by_edge.setdefault((fact.before, fact.after), fact)
        for fact in self._testimonies:
            fact_by_edge[(fact.before, fact.after)] = fact

        adjacency = {name: set() for name in self._events}
        for before, after in fact_by_edge:
            adjacency[before].add(after)

        contradictions = []
        components = self._find_strongly_connected_components(adjacency)
        for component in components:
            nodes = set(component)
            is_cycle = len(component) > 1 or component[0] in adjacency.get(
                component[0], ())
            if not is_cycle:
                continue
            cycle = self._extract_cycle(nodes, adjacency)
            facts = [
                fact_by_edge[(before, after)]
                for before, after in zip(cycle, cycle[1:])]
            contradictions.append(TimelineContradiction(facts))

        if contradictions:
            return SolveResult(contradictions, None, None)

        layers, allowed_positions = self._layered_sort(adjacency)
        return SolveResult(contradictions, layers, allowed_positions)
