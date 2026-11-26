import enum


class SpecialHeaders(enum.Enum):
    """Used by user_api_key_auth.py to get litellm key"""

    gateway_authorization = "Authorization"
    azure_authorization = "API-Key"

    @classmethod
    def litellm_credential_header_names(cls) -> "frozenset[str]":
        print("jjj")
        return frozenset(
            header.value.lower()
            for header in (
                cls.gateway_authorization,
                cls.azure_authorization,
            )
        )



res =  SpecialHeaders.gateway_authorization.value

print(res,SpecialHeaders.litellm_credential_header_names())