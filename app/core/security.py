from typing import Final
from app.core.auth import SpecialHeaders
from fastapi.security.api_key import APIKeyHeader

api_key_header:Final = APIKeyHeader(
    name=SpecialHeaders.gateway_authorization,
    auto_error=False,
    description="Bearer token"
)

