# Copyright (c) 2016 Red Hat, Inc.
# Author: Stanislav Kontar, Red Hat Product Security
# License: LGPLv3+

"""
All exceptions needed by CVSS library.
"""


class CVSSError(Exception):
    """
    General CVSS exception.
    """

    pass


class CVSS2Error(CVSSError):
    """
    General CVSS2 exception.
    """

    pass


class CVSS2MalformedError(CVSS2Error):
    """
    Exception for malformed input CVSS2 vectors.
    """

    pass


class CVSS2MandatoryError(CVSS2Error):
    """
    Exception for missing mandatory fields.
    """

    pass


class CVSS2RHScoreDoesNotMatch(CVSS2Error):
    """
    Exception when parsing CVSS2 vectors in Red Hat notation, which have score not matching the
    computed score.
    """

    pass


class CVSS2RHMalformedError(CVSS2Error):
    """
    Exception for malformed input CVSS2 vectors in Red Hat notation.
    """

    pass


class CVSS3Error(CVSSError):
    """
    General CVSS3 exception.
    """

    pass


class CVSS3MalformedError(CVSS3Error):
    """
    Exception for malformed input CVSS3 vectors.
    """

    pass


class CVSS3MandatoryError(CVSS3Error):
    """
    Exception for missing mandatory fields.
    """

    pass


class CVSS3RHScoreDoesNotMatch(CVSS3Error):
    """
    Exception when parsing CVSS3 vectors in Red Hat notation, which have score not matching the
    computed score.
    """

    pass


class CVSS3RHMalformedError(CVSS3Error):
    """
    Exception for malformed input CVSS3 vectors in Red Hat notation.
    """

    pass


class CVSS4Error(CVSSError):
    """
    General CVSS4 exception.
    """

    pass


class CVSS4MalformedError(CVSS4Error):
    """
    Exception for malformed input CVSS4 vectors.
    """

    pass


class CVSS4MandatoryError(CVSS4Error):
    """
    Exception for missing mandatory fields.
    """

    pass


class CVSS4RHScoreDoesNotMatch(CVSS4Error):
    """
    Exception when parsing CVSS4 vectors in Red Hat notation, which have score not matching the
    computed score.
    """

    pass


class CVSS4RHMalformedError(CVSS4Error):
    """
    Exception for malformed input CVSS4 vectors in Red Hat notation.
    """

    pass


class AssessmentError(CVSSError):
    """
    General exception for versioned, multi-zone security assessments.
    """

    pass


class AssessmentMissingEvidenceError(AssessmentError):
    """
    Exception raised when a zone lacks the environmental evidence required for an
    assessment. Missing evidence must be supplied explicitly for the affected zone;
    assumptions from other zones are never used as a substitute.
    """

    pass


class AssessmentZoneNotFoundError(AssessmentError):
    """
    Exception raised when an assessment is requested for an unknown zone.
    """

    pass


class AssessmentDuplicateZoneError(AssessmentError):
    """
    Exception raised when more than one assessment is registered for the same zone.
    """

    pass
