# -*- coding: utf-8 -*-

from __future__ import absolute_import

import hashlib

from .match import match
from .types import (
    APPLICATION,
    ARCHIVE,
    AUDIO,
    DOCUMENT,
    FONT,
    IMAGE,
    VIDEO,
)
from .utils import get_bytes

__all__ = (
    'CHANNEL_VIDEO',
    'CHANNEL_OFFICE',
    'CATEGORIES',
    'categorize',
    'fingerprint',
    'Observation',
    'ChannelRules',
    'Decision',
    'Confirmation',
    'default_rulesets',
    'AdmissionView',
)

# Supported admission channels
CHANNEL_VIDEO = 'video'
CHANNEL_OFFICE = 'office'

# Category names attributed to matched types, in matching priority order
CATEGORIES = (
    ('image', IMAGE),
    ('audio', AUDIO),
    ('video', VIDEO),
    ('font', FONT),
    ('document', DOCUMENT),
    ('archive', ARCHIVE),
    ('application', APPLICATION),
)


def categorize(kind):
    """
    Attributes a matched type instance to its category name.

    Args:
        kind: Type instance as returned by filetype.guess().

    Returns:
        The category name as string. E.g: video, document.
        None if the type is not part of a known category.
    """
    if kind is None:
        return None

    for name, matchers in CATEGORIES:
        for matcher in matchers:
            if kind is matcher or kind.mime == matcher.mime:
                return name
    return None


def fingerprint(buf):
    """
    Computes a stable content fingerprint for audit lookups.

    Args:
        buf: bytearray of file signature bytes.

    Returns:
        The SHA1 hexdigest of the given bytes.
    """
    return hashlib.sha1(bytes(buf)).hexdigest()


class Observation(object):
    """
    First explainability layer: what the matcher plugins
    observed for a given input.
    """
    def __init__(self, kind):
        self.matched = kind is not None
        self.matcher = type(kind).__name__ if kind is not None else None
        self.mime = kind.mime if kind is not None else None
        self.extension = kind.extension if kind is not None else None
        self.container = getattr(kind, 'container', None)

    def as_dict(self):
        return {
            'matched': self.matched,
            'matcher': self.matcher,
            'mime': self.mime,
            'extension': self.extension,
            'container': self.container,
        }


class ChannelRules(object):
    """
    Admission rules of a single channel. Rules are versioned
    per channel, so changing one channel never invalidates
    the historical confirmations of another channel.

    Args:
        channel: channel name. E.g: video, office.
        categories: tuple of admitted category names.
        containers: tuple of admitted container formats,
            or None to not restrict containers.
        version: rules version, bump it on every rules change.
    """
    def __init__(self, channel, categories, containers=None, version=1):
        self.channel = channel
        self.categories = tuple(categories)
        self.containers = tuple(containers) if containers is not None else None
        self.version = version

    def allows(self, category, container):
        """
        Evaluates a category/container pair against the rules.

        Returns:
            A (admitted, reason) tuple explaining the outcome.
        """
        if category not in self.categories:
            return False, (
                'category "%s" is not admitted by channel "%s"'
                % (category, self.channel)
            )

        if self.containers is not None and container not in self.containers:
            return False, (
                'container "%s" is not admitted by channel "%s"'
                % (container, self.channel)
            )

        return True, (
            'category "%s" is admitted by channel "%s" rules v%s'
            % (category, self.channel, self.version)
        )


class Decision(object):
    """
    Full three-layer admission view of a single evaluation:
    plugin observation, category attribution and business decision.
    """
    def __init__(self, channel, observation, category, admitted,
                 reason, rules_version, content_fingerprint):
        self.channel = channel
        self.observation = observation
        self.category = category
        self.admitted = admitted
        self.reason = reason
        self.rules_version = rules_version
        self.fingerprint = content_fingerprint

    def as_dict(self):
        return {
            'channel': self.channel,
            'fingerprint': self.fingerprint,
            'observation': self.observation.as_dict(),
            'category': self.category,
            'decision': {
                'admitted': self.admitted,
                'reason': self.reason,
                'rules_version': self.rules_version,
            },
        }


class Confirmation(object):
    """
    Auditable record of a past admission decision. A confirmation
    stays usable while the rules of its channel remain unchanged.
    """
    def __init__(self, decision):
        self.channel = decision.channel
        self.fingerprint = decision.fingerprint
        self.category = decision.category
        self.mime = decision.observation.mime
        self.admitted = decision.admitted
        self.rules_version = decision.rules_version

    def as_dict(self):
        return {
            'channel': self.channel,
            'fingerprint': self.fingerprint,
            'category': self.category,
            'mime': self.mime,
            'admitted': self.admitted,
            'rules_version': self.rules_version,
        }


def default_rulesets():
    """
    Builds the default per-channel admission rules.

    Returns:
        A dict mapping channel names to ChannelRules.
    """
    return {
        CHANNEL_VIDEO: ChannelRules(
            CHANNEL_VIDEO,
            categories=('video', 'audio'),
        ),
        CHANNEL_OFFICE: ChannelRules(
            CHANNEL_OFFICE,
            categories=('document',),
            containers=('zip', 'ole2'),
        ),
    }


class AdmissionView(object):
    """
    Auditable admission view evaluating inputs per channel.
    Every evaluation is explainable at three layers: plugin
    observation, category attribution and business decision.
    """
    def __init__(self, rulesets=None):
        self.rulesets = dict(rulesets) if rulesets else default_rulesets()
        self._confirmations = []

    def evaluate(self, obj, channel):
        """
        Evaluates the given input against the rules of a channel.

        Args:
            obj: path to file, bytes or bytearray.
            channel: channel name. E.g: video, office.

        Returns:
            A Decision instance with the three explainability layers.

        Raises:
            ValueError: if the channel has no rules registered.
        """
        rules = self.rulesets.get(channel)
        if rules is None:
            raise ValueError('No admission rules for channel: %s' % channel)

        buf = get_bytes(obj)
        kind = match(buf)
        observation = Observation(kind)
        category = categorize(kind)

        if kind is None:
            admitted, reason = False, 'no matcher plugin recognized the input'
        else:
            admitted, reason = rules.allows(category, observation.container)

        return Decision(
            channel=channel,
            observation=observation,
            category=category,
            admitted=admitted,
            reason=reason,
            rules_version=rules.version,
            content_fingerprint=fingerprint(buf),
        )

    def explain(self, obj, channel):
        """
        Evaluates the given input and returns the three-layer
        admission view as a plain dict.
        """
        return self.evaluate(obj, channel).as_dict()

    def confirm(self, obj, channel):
        """
        Evaluates the given input and records the decision
        as an auditable confirmation.

        Returns:
            The recorded Confirmation instance.
        """
        confirmation = Confirmation(self.evaluate(obj, channel))
        self._confirmations.append(confirmation)
        return confirmation

    def history(self, channel=None):
        """
        Lists recorded confirmations, optionally filtered by channel.
        """
        return [
            confirmation for confirmation in self._confirmations
            if channel is None or confirmation.channel == channel
        ]

    def update_rules(self, rules):
        """
        Replaces the rules of a single channel. Historical
        confirmations of other channels are not affected.

        Args:
            rules: ChannelRules instance replacing the current ones.
        """
        self.rulesets[rules.channel] = rules

    def verify(self, confirmation):
        """
        Checks if a historical confirmation is still usable,
        i.e. the rules of its channel have not changed since.

        Returns:
            True if the confirmation can still be relied upon.
        """
        rules = self.rulesets.get(confirmation.channel)
        return (
            rules is not None
            and rules.version == confirmation.rules_version
        )
