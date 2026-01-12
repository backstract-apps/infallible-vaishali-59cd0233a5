"""
Auto-generated middleware file
Contains middleware functions and groups defined in the collection
"""

import os
from fastapi import Request, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from typing import Callable, List, Dict, Any
import jwt
from clerk_backend_api import Clerk
from clerk_backend_api.security.types import AuthenticateRequestOptions
import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware


# Middleware: Decrypt Token Middleware
# Slug: decrypt_token_middleware
async def decrypt_token_middleware(request: Request) -> Dict[str, Any]:
    """
    Decrypt Token Middleware
    Generated from middleware ID: mid_6aa57ced1ef043efb3f0da3c6d478061
    """
    try:
        from fastapi import FastAPI, Request, Response
        from fastapi.responses import JSONResponse
        import os
        import logging
        import jwt
        from typing import Optional, Dict, Any
        import re
        from sqlalchemy import text
        from database import SessionLocal

        # Configure logging
        logging.basicConfig(level=logging.INFO)
        logger = logging.getLogger(__name__)

        def setup_decrypt_token_middleware(app: FastAPI) -> FastAPI:
            """
            Setup JWT Token Decryption middleware with database validation
            """
            logger.debug(
                "\n\n[DecryptToken] Setting up JWT Token Decryption middleware"
            )

            # Get configuration from environment variables
            decryption_algorithm = os.getenv("DECRYPTION_ALGORITHM", "HS256")
            decryption_token_key = os.getenv("DECRYPTION_TOKEN_KEY", "")
            decryption_validation_table = os.getenv("DECRYPTION_VALIDATION_TABLE", "")
            decryption_validation_column = os.getenv(
                "DECRYPTION_VALIDATION_COLUMN", "id"
            )
            decryption_key = os.getenv("DECRYPTION_KEY", "")

            logger.debug(
                f"\n\n[DecryptToken] Configuration - Algorithm: {decryption_algorithm}, Token Key: {decryption_token_key}, Validation Table: {decryption_validation_table or 'None'}, Validation Column: {decryption_validation_column}"
            )

            # Validate required configurations
            if not decryption_key:
                logger.warning(
                    "\n\n[DecryptToken] DECRYPTION_KEY not configured - JWT decryption will be disabled"
                )
                return app

            if not decryption_token_key:
                logger.warning(
                    "\n\n[DecryptToken] DECRYPTION_TOKEN_KEY not configured - JWT decryption will be disabled"
                )
                return app

            # Parse token key template (e.g., "{{token.email}}" -> "email")
            token_key = decryption_token_key
            match = re.search(r"\{\{token\.(\w+)\}\}", decryption_token_key)
            if match:
                token_key = match.group(1)
                logger.debug(
                    f"\n\n[DecryptToken] Parsed token key from template: {token_key}"
                )
            else:
                logger.debug(f"\n\n[DecryptToken] Using token key as-is: {token_key}")

            # Database validation enabled only if table is configured
            db_validation_enabled = bool(decryption_validation_table)

            if db_validation_enabled:
                logger.debug(
                    f"\n\n[DecryptToken] JWT decryption enabled with database validation on {decryption_validation_table}.{decryption_validation_column}"
                )
            else:
                logger.debug(
                    "\n\n[DecryptToken] JWT decryption enabled without database validation"
                )

            # Get root_path from app configuration
            root_path = (
                app.root_path if hasattr(app, "root_path") and app.root_path else ""
            )
            logger.debug(
                f"\n\n[DecryptToken] App root_path configured as: '{root_path}'"
            )

            def validate_token_in_database(token_value: Any) -> bool:
                """
                Validate the extracted token value against the database
                """
                if not db_validation_enabled:
                    logger.debug(
                        "\n\n[DecryptToken] Database validation disabled, skipping"
                    )
                    return True

                db = SessionLocal()
                try:
                    query = text(
                        f"SELECT COUNT(*) FROM {decryption_validation_table} WHERE {decryption_validation_column} = :value"
                    )
                    logger.debug(
                        f"\n\n[DecryptToken] Executing query on {decryption_validation_table}.{decryption_validation_column} with value: {token_value}"
                    )
                    result = db.execute(query, {"value": token_value})
                    count = result.scalar()
                    logger.debug(f"\n\n[DecryptToken] Query returned count: {count}")
                    return count > 0
                except Exception as e:
                    logger.error(
                        f"\n\n[DecryptToken] Database validation error: {str(e)}",
                        exc_info=True,
                    )
                    return False
                finally:
                    db.close()

            @app.middleware("http")
            async def decrypt_token_middleware(request: Request, call_next):
                # Define public paths that don't require authentication
                public_paths = [
                    "/docs",
                    "/openapi.json",
                    "/redoc",
                    "/metrics",
                    "/health",
                    "/healthz",
                    "/favicon.ico",
                ]

                # Get the path without root_path prefix for comparison
                request_path = request.url.path
                path_to_check = request_path
                if root_path and request_path.startswith(root_path):
                    path_to_check = request_path[len(root_path) :]
                    logger.debug(
                        f"\n\n[DecryptToken] Stripped root_path from '{request_path}' -> '{path_to_check}'"
                    )

                # Skip authentication for public paths
                if path_to_check in public_paths or path_to_check.startswith(
                    "/metrics"
                ):
                    logger.debug(
                        f"\n\n[DecryptToken] Skipping authentication for public path: {request_path} (normalized: {path_to_check})"
                    )
                    response = await call_next(request)
                    return response

                # Log request entry
                logger.debug(
                    f"\n\n[DecryptToken] Processing request: {request.method} {request.url.path}"
                )

                # Extract JWT token from Authorization header
                auth_header = request.headers.get(
                    "Authorization"
                ) or request.headers.get("authorization")

                if not auth_header:
                    # No token provided - return unauthorized error
                    logger.warning(
                        f"\n\n[DecryptToken] No Authorization header found for {request.url.path} - returning Unauthorized"
                    )
                    return JSONResponse(
                        status_code=401,
                        content={
                            "detail": "Authorization header missing",
                            "error": "unauthorized",
                        },
                    )

                logger.debug(
                    f"\n\n[DecryptToken] Authorization header found: {auth_header[:20]}..."
                    if len(auth_header) > 20
                    else f"[DecryptToken] Authorization header found"
                )

                # Extract token from "Bearer <token>" format
                token = None
                if auth_header.startswith("Bearer "):
                    token = auth_header[7:]
                    logger.debug(
                        "\n\n[DecryptToken] Extracted token from 'Bearer ' prefix"
                    )
                elif auth_header.startswith("bearer "):
                    token = auth_header[7:]
                    logger.debug(
                        "\n\n[DecryptToken] Extracted token from 'bearer ' prefix"
                    )
                else:
                    token = auth_header
                    logger.debug(
                        "\n\n[DecryptToken] Using raw Authorization header as token (no Bearer prefix)"
                    )

                try:
                    # Decode and verify JWT token
                    logger.debug(
                        f"\n\n[DecryptToken] Attempting to decode JWT with algorithm: {decryption_algorithm}"
                    )
                    decoded_token = jwt.decode(
                        token, decryption_key, algorithms=[decryption_algorithm]
                    )
                    logger.debug(
                        f"\n\n[DecryptToken] JWT decoded successfully. Token contains keys: {list(decoded_token.keys())}"
                    )
                    logger.debug(
                        f"\n\n[DecryptToken] Full decoded token object: {decoded_token}"
                    )

                    # Extract the required key from decoded token
                    if token_key not in decoded_token:
                        logger.warning(
                            f"\n\n[DecryptToken] Required key '{token_key}' not found in JWT token. Available keys: {list(decoded_token.keys())}"
                        )
                        return JSONResponse(
                            status_code=401,
                            content={
                                "detail": f"Invalid token: required field '{token_key}' not found",
                                "error": "authentication_failed",
                            },
                        )

                    token_value = decoded_token[token_key]
                    logger.debug(
                        f"\n\n[DecryptToken] Extracted token value: {token_key}={token_value}"
                    )
                    logger.debug(
                        f"\n\n[DecryptToken] Extracted '{token_key}' from decoded token: '{token_value}'"
                    )

                    # Validate against database if enabled
                    if db_validation_enabled:
                        logger.debug(
                            f"\n\n[DecryptToken] Starting database validation for {token_key}={token_value} in table {decryption_validation_table}"
                        )
                        is_valid = validate_token_in_database(token_value)
                        logger.debug(
                            f"\n\n[DecryptToken] Database validation result: {'VALID' if is_valid else 'INVALID'}"
                        )
                        if not is_valid:
                            logger.warning(
                                f"\n\n[DecryptToken] Token validation failed: {token_key}={token_value} not found in {decryption_validation_table}.{decryption_validation_column}"
                            )
                            return JSONResponse(
                                status_code=401,
                                content={
                                    "detail": "Invalid token: user not found or inactive",
                                    "error": "authentication_failed",
                                },
                            )

                    # Store decoded token in request state for use in route handlers
                    request.state.decoded_token = decoded_token
                    request.state.token_user = token_value
                    logger.debug(
                        f"\n\n[DecryptToken] Stored decoded token in request state"
                    )

                    logger.debug(
                        f"\n\n[DecryptToken] Token validated successfully for {token_key}={token_value}"
                    )

                except jwt.ExpiredSignatureError:
                    logger.warning(
                        f"\n\n[DecryptToken] JWT token has expired for {request.url.path}"
                    )
                    return JSONResponse(
                        status_code=401,
                        content={
                            "detail": "Token has expired",
                            "error": "token_expired",
                        },
                    )
                except jwt.InvalidTokenError as e:
                    logger.warning(
                        f"\n\n[DecryptToken] Invalid JWT token for {request.url.path}: {str(e)}"
                    )
                    return JSONResponse(
                        status_code=401,
                        content={"detail": "Invalid token", "error": "invalid_token"},
                    )
                except Exception as e:
                    logger.error(
                        f"\n\n[DecryptToken] Token decryption error for {request.url.path}: {str(e)}",
                        exc_info=True,
                    )
                    return JSONResponse(
                        status_code=500,
                        content={
                            "detail": "Internal server error during authentication",
                            "error": "server_error",
                        },
                    )

                # Process request
                logger.debug(
                    f"\n\n[DecryptToken] Proceeding to route handler for {request.url.path}"
                )
                response = await call_next(request)
                logger.debug(
                    f"\n\n[DecryptToken] Request completed with status {response.status_code}"
                )

                return response

            return app

        return {}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Middleware error: {str(e)}")


# Middleware: Request ID Middleware
# Slug: request_id_middleware
async def request_id_middleware(request: Request) -> Dict[str, Any]:
    """
    Request ID Middleware
    Generated from middleware ID: mid_09de7b3553294aee8ae87e1069d0f771
    """
    try:
        from fastapi import FastAPI, Request, Response
        import os
        import uuid
        import json
        from typing import Optional, Dict, Any

        def setup_request_id_middleware(app: FastAPI) -> FastAPI:
            """
            Setup Request ID middleware with configurable ID type and custom profile
            """

            # Get configuration from environment variables
            id_type = os.getenv("REQUEST_ID_TYPE", "uuid").lower()
            custom_profile_json = os.getenv("REQUEST_ID_CUSTOM_PROFILE", "")
            header_name = os.getenv("REQUEST_ID_HEADER_NAME", "X-Request-ID")

            # Parse custom profile if provided
            custom_profile: Optional[Dict[str, Any]] = None
            if custom_profile_json:
                try:
                    custom_profile = json.loads(custom_profile_json)
                except json.JSONDecodeError:
                    custom_profile = None

            # Validate ID type
            valid_id_types = ["uuid", "x-request-id", "custom"]
            if id_type not in valid_id_types:
                id_type = "uuid"

            def generate_request_id(request: Request) -> str:
                """
                Generate or extract request ID based on configured ID type
                """
                if id_type == "x-request-id":
                    # Use existing X-Request-ID header if present, otherwise generate UUID
                    existing_id = request.headers.get(
                        "X-Request-ID"
                    ) or request.headers.get("x-request-id")
                    if existing_id:
                        return existing_id
                    return str(uuid.uuid4())

                elif id_type == "custom" and custom_profile:
                    # Use custom profile to generate ID
                    # Custom profile can specify:
                    # - prefix: string prefix for the ID
                    # - suffix: string suffix for the ID
                    # - format: "uuid" or "hex" or "numeric"
                    # - length: length for hex/numeric formats

                    prefix = custom_profile.get("prefix", "")
                    suffix = custom_profile.get("suffix", "")
                    format_type = custom_profile.get("format", "uuid").lower()
                    length = int(custom_profile.get("length", 16))

                    if format_type == "uuid":
                        generated_id = str(uuid.uuid4())
                    elif format_type == "hex":
                        generated_id = uuid.uuid4().hex[:length]
                    elif format_type == "numeric":
                        # Generate numeric ID from UUID
                        generated_id = str(uuid.uuid4().int)[:length]
                    else:
                        generated_id = str(uuid.uuid4())

                    # Combine prefix, generated ID, and suffix
                    return f"{prefix}{generated_id}{suffix}"

                else:
                    # Default: generate UUID
                    return str(uuid.uuid4())

            @app.middleware("http")
            async def request_id_middleware(request: Request, call_next):
                # Generate or extract request ID
                request_id = generate_request_id(request)

                # Store request ID in request state for use in other middleware/handlers
                request.state.request_id = request_id

                # Process request
                response = await call_next(request)

                # Add request ID to response headers
                response.headers[header_name] = request_id

                return response

            return app

        return {}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Middleware error: {str(e)}")


# Middleware: CORS Middleware
# Slug: cors_middleware
async def cors_middleware(request: Request) -> Dict[str, Any]:
    """
    CORS Middleware
    Generated from middleware ID: mid_98fd96bb93634522af9ba9a46e3121b6
    """
    try:

        def setup_cors_middleware(app: FastAPI):
            """
            Setup CORS middleware with configuration from environment variables
            """

            # Get CORS configuration from environment variables
            origins = os.getenv("CORS_ORIGIN", "*").split(",")
            methods = os.getenv("CORS_METHOD", "GET,POST,PUT,DELETE,OPTIONS").split(",")
            allowed_headers = os.getenv("CORS_HEADERS", "*").split(",")
            exposed_headers = (
                os.getenv("CORS_EXPOSED_HEADERS", "").split(",")
                if os.getenv("CORS_EXPOSED_HEADERS")
                else []
            )
            credentials = os.getenv("CORS_CREDENTIALS", "false").lower() == "true"
            max_age = int(os.getenv("CORS_MAX_AGE", "3600"))

            # Add CORS middleware
            app.add_middleware(
                CORSMiddleware,
                allow_origins=origins,
                allow_credentials=credentials,
                allow_methods=methods,
                allow_headers=allowed_headers,
                expose_headers=exposed_headers,
                max_age=max_age,
            )

            return app

        return {}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Middleware error: {str(e)}")


# Middleware Group Dependency Functions


async def default_dependency(request: Request) -> Dict[str, Any]:
    """
    Dependency function for middleware group: default
    Executes all middlewares in the group in sequence
    """
    result = {}

    # Execute request_id_middleware
    middleware_result = await request_id_middleware(request)
    if isinstance(middleware_result, dict):
        result.update(middleware_result)
        # Store middleware variables in request.state for API handlers to access
        for key, value in middleware_result.items():
            setattr(request.state, key, value)

    # Execute decrypt_token_middleware
    middleware_result = await decrypt_token_middleware(request)
    if isinstance(middleware_result, dict):
        result.update(middleware_result)
        # Store middleware variables in request.state for API handlers to access
        for key, value in middleware_result.items():
            setattr(request.state, key, value)

    # Execute cors_middleware
    middleware_result = await cors_middleware(request)
    if isinstance(middleware_result, dict):
        result.update(middleware_result)
        # Store middleware variables in request.state for API handlers to access
        for key, value in middleware_result.items():
            setattr(request.state, key, value)

    return result
