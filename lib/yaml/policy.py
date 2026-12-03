__all__ = ['NodePolicyError', 'StandardYAMLNodePolicy']

from .constructor import ConstructorError
from .nodes import MappingNode, ScalarNode, SequenceNode


class NodePolicyError(ConstructorError):
    pass


class StandardYAMLNodePolicy:
    standard_tags = frozenset((
        'tag:yaml.org,2002:null',
        'tag:yaml.org,2002:bool',
        'tag:yaml.org,2002:int',
        'tag:yaml.org,2002:float',
        'tag:yaml.org,2002:binary',
        'tag:yaml.org,2002:timestamp',
        'tag:yaml.org,2002:omap',
        'tag:yaml.org,2002:pairs',
        'tag:yaml.org,2002:set',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:seq',
        'tag:yaml.org,2002:map',
        'tag:yaml.org,2002:merge',
        'tag:yaml.org,2002:value',
    ))

    def __init__(self, allowed_tags=None, rejected_tags=()):
        if allowed_tags is None:
            allowed_tags = self.standard_tags
        self.allowed_tags = frozenset(allowed_tags)
        self.rejected_tags = frozenset(rejected_tags)

    def check_document(self, node):
        visited = set()
        self.check_node(node, visited)

    def check_node(self, node, visited):
        if id(node) in visited:
            return
        visited.add(id(node))

        self.check_tag(node)
        if isinstance(node, ScalarNode):
            return
        if isinstance(node, SequenceNode):
            for child in node.value:
                self.check_node(child, visited)
            return
        if isinstance(node, MappingNode):
            for key_node, value_node in node.value:
                self.check_node(key_node, visited)
                self.check_node(value_node, visited)

    def check_tag(self, node):
        if node.tag in self.rejected_tags:
            raise NodePolicyError(
                None, None,
                'custom tag %r is explicitly rejected by the node policy'
                % node.tag,
                node.start_mark)
        if node.tag not in self.allowed_tags:
            raise NodePolicyError(
                None, None,
                'custom tag %r is not allowed by the node policy' % node.tag,
                node.start_mark)
