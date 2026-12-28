"""网关统一业务异常。"""


class GatewayError(Exception):
    def __init__(self, message: str, status_code: int = 400, error_code: str = "gateway_error"):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
