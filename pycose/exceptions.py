class CoseIllegalAlgorithm(Exception):
    pass


class CoseUnsupportedCurve(Exception):
    pass


class CoseIllegalKeyOps(Exception):
    pass


class CoseIllegalKeyType(Exception):
    pass


class CoseMalformedMessage(Exception):
    pass


class CoseInvalidKey(Exception):
    pass


class CoseException(Exception):
    pass


class ReceiverResponsibilityError(CoseException):
    def __init__(self, *args):
        super().__init__(*args)
        self.route_errors = args[1] if len(args) > 1 else {}
