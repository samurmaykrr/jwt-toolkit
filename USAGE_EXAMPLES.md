# JWT Toolkit - Usage Examples

## Basic Operations

### 1. Generate a Simple Token

```bash
uv run jwt-toolkit generate \
  --secret "my-secret-key" \
  --subject "user-123" \
  --expires-in 1h
```

### 2. Decode a Token

```bash
uv run jwt-toolkit decode "eyJhbGci...your-token-here"
```

### 3. Decode with Verification

```bash
uv run jwt-toolkit decode "your-token" \
  --verify \
  --secret "my-secret-key"
```

## Production-Style Authentication

### User Roles and Permissions

#### Admin Token
```bash
uv run jwt-toolkit generate \
  --secret "production-secret" \
  --subject "admin-001" \
  --issuer "auth-service" \
  --expires-in 15m \
  --claims '{
    "email": "admin@company.com",
    "role": "admin",
    "permissions": ["users:read", "users:write", "users:delete"],
    "tenant_id": "tenant-1"
  }'
```

#### Developer Token
```bash
uv run jwt-toolkit generate \
  --secret "production-secret" \
  --subject "dev-001" \
  --issuer "auth-service" \
  --expires-in 15m \
  --claims '{
    "email": "dev@company.com",
    "role": "developer",
    "permissions": ["resources:read", "resources:write", "deploy:execute"],
    "tenant_id": "tenant-1"
  }'
```

#### Viewer Token (Read-Only)
```bash
uv run jwt-toolkit generate \
  --secret "production-secret" \
  --subject "viewer-001" \
  --issuer "auth-service" \
  --expires-in 15m \
  --claims '{
    "email": "viewer@company.com",
    "role": "viewer",
    "permissions": ["resources:read", "logs:read"],
    "tenant_id": "tenant-1"
  }'
```

## Token Refresh Flow

### Generate Access Token (Short-lived)
```bash
ACCESS_TOKEN=$(uv run jwt-toolkit generate \
  --secret "access-secret" \
  --subject "user-123" \
  --expires-in 15m \
  --claims '{"token_type": "access", "role": "user"}')
```

### Generate Refresh Token (Long-lived)
```bash
REFRESH_TOKEN=$(uv run jwt-toolkit generate \
  --secret "refresh-secret" \
  --subject "user-123" \
  --expires-in 7d \
  --claims '{"token_type": "refresh"}')
```

## Multi-Tenant Support

### Tenant 1 User
```bash
uv run jwt-toolkit generate \
  --secret "app-secret" \
  --subject "user-001" \
  --claims '{
    "email": "user@tenant1.com",
    "tenant_id": "tenant-1",
    "tenant_name": "Acme Corp",
    "role": "admin"
  }'
```

### Tenant 2 User
```bash
uv run jwt-toolkit generate \
  --secret "app-secret" \
  --subject "user-002" \
  --claims '{
    "email": "user@tenant2.com",
    "tenant_id": "tenant-2",
    "tenant_name": "TechStart Inc",
    "role": "user"
  }'
```

## Advanced Algorithms

### RSA (RS256)

Generate RSA keys:
```bash
# Generate private key
openssl genrsa -out private_key.pem 2048

# Extract public key
openssl rsa -in private_key.pem -pubout -out public_key.pem
```

Generate token with RSA:
```bash
uv run jwt-toolkit generate \
  --private-key private_key.pem \
  --algorithm RS256 \
  --subject "user-123" \
  --expires-in 1h
```

Verify with public key:
```bash
uv run jwt-toolkit decode "your-token" \
  --verify \
  --public-key public_key.pem
```

### Different HMAC Algorithms

#### HS384
```bash
uv run jwt-toolkit generate \
  --secret "stronger-secret-key-for-384" \
  --algorithm HS384 \
  --subject "user-123"
```

#### HS512
```bash
uv run jwt-toolkit generate \
  --secret "strongest-secret-key-for-512-bits" \
  --algorithm HS512 \
  --subject "user-123"
```

## Claims from File

Create `claims.json`:
```json
{
  "email": "john.doe@company.com",
  "first_name": "John",
  "last_name": "Doe",
  "role": "admin",
  "permissions": ["read", "write", "delete"],
  "department": "Engineering",
  "employee_id": "EMP-12345"
}
```

Generate token from file:
```bash
uv run jwt-toolkit generate \
  --secret "my-secret" \
  --claims-file claims.json \
  --expires-in 1h
```

## Real-World Scenarios

### API Gateway Authentication

```bash
# Generate token for API access
API_TOKEN=$(uv run jwt-toolkit generate \
  --secret "api-gateway-secret" \
  --issuer "api-gateway" \
  --audience "backend-services" \
  --subject "client-app-001" \
  --expires-in 1h \
  --claims '{
    "client_id": "mobile-app-v2",
    "scopes": ["users:read", "posts:write", "comments:read"],
    "rate_limit": 1000
  }')

# Save to file for later use
echo "$API_TOKEN" > api_token.jwt

# Use in API requests (simulated)
echo "Authorization: Bearer $API_TOKEN"
```

### Microservices Communication

```bash
# Service A generates token for Service B
uv run jwt-toolkit generate \
  --secret "inter-service-secret" \
  --issuer "service-a" \
  --audience "service-b" \
  --subject "service-a-instance-01" \
  --expires-in 5m \
  --claims '{
    "service_name": "user-service",
    "operation": "get_user_profile",
    "trace_id": "trace-12345"
  }'
```

### Session Management

```bash
# Generate session token
SESSION_TOKEN=$(uv run jwt-toolkit generate \
  --secret "session-secret" \
  --subject "session-abc123" \
  --expires-in 30m \
  --claims '{
    "session_id": "sess_abc123xyz",
    "user_id": "user-456",
    "ip_address": "192.168.1.100",
    "user_agent": "Mozilla/5.0...",
    "login_time": "'$(date -u +%s)'"
  }')
```

## Testing Scenarios

### Test Expired Token

```bash
# Generate token that expires in 5 seconds
SHORT_TOKEN=$(uv run jwt-toolkit generate \
  --secret "test-secret" \
  --subject "test-user" \
  --expires-in 5)

# Decode immediately (should work)
uv run jwt-toolkit decode "$SHORT_TOKEN"

# Wait 6 seconds
sleep 6

# Try to decode again (shows expired)
uv run jwt-toolkit decode "$SHORT_TOKEN"
```

### Test Invalid Signature

```bash
# Generate with one secret
TOKEN=$(uv run jwt-toolkit generate \
  --secret "secret-1" \
  --subject "user-123")

# Try to validate with different secret (should fail)
uv run jwt-toolkit validate "$TOKEN" --secret "secret-2"
```

## Duration Formats

The toolkit supports flexible duration formats:

```bash
# Seconds
--expires-in 3600

# Minutes
--expires-in 30m

# Hours  
--expires-in 2h

# Days
--expires-in 7d

# Combined
--expires-in 1h30m

# One week
--expires-in 7d

# One day
--expires-in 24h
--expires-in 1d
```

## Tips and Best Practices

1. **Use strong secrets in production**
   - Minimum 32 characters
   - Use cryptographically random strings
   - Store in environment variables, not in code

2. **Short-lived access tokens**
   - 5-15 minutes for high security
   - 1 hour for standard applications
   - Use refresh tokens for longer sessions

3. **Include necessary claims**
   - Always include `sub` (subject/user ID)
   - Add `iss` (issuer) for token origin
   - Use `aud` (audience) for intended recipients
   - Include `exp` (expiration) for security

4. **Role-Based Access Control**
   - Store roles and permissions in token claims
   - Validate permissions on each API request
   - Keep permission lists reasonable in size

5. **Multi-tenant applications**
   - Always include `tenant_id` in claims
   - Validate tenant access on every request
   - Isolate data by tenant

