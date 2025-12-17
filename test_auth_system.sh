#!/usr/bin/env bash

##############################################################################
# JWT Toolkit - Production-Style Authentication Testing Script
# 
# This script simulates a real-world authentication system with:
# - User authentication (login)
# - Role-Based Access Control (RBAC)
# - Token refresh mechanisms
# - Permission-based authorization
# - Token expiration handling
# - Multi-tenant support
##############################################################################

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
NC='\033[0m' # No Color

# Configuration
AUTH_SECRET="production-secret-key-change-in-real-world-12345"
REFRESH_SECRET="refresh-secret-key-also-change-this-67890"
ACCESS_TOKEN_EXPIRY="15m"
REFRESH_TOKEN_EXPIRY="7d"
API_ISSUER="auth-service"
API_AUDIENCE="api-gateway"

# Temporary directory for storing tokens and test data
TEST_DIR="./jwt_test_session"
mkdir -p "$TEST_DIR"

# User database simulation (in production, this would be a real database)
declare -A USERS
USERS[admin@company.com]="admin_password:admin:tenant-1"
USERS[developer@company.com]="dev_password:developer:tenant-1"
USERS[viewer@company.com]="viewer_password:viewer:tenant-1"
USERS[manager@company.com]="manager_password:manager:tenant-2"

# Role permissions mapping
declare -A ROLE_PERMISSIONS
ROLE_PERMISSIONS[admin]="users:read,users:write,users:delete,resources:read,resources:write,resources:delete,settings:read,settings:write"
ROLE_PERMISSIONS[developer]="resources:read,resources:write,logs:read,deploy:execute"
ROLE_PERMISSIONS[manager]="users:read,resources:read,reports:read,reports:write"
ROLE_PERMISSIONS[viewer]="resources:read,logs:read"

##############################################################################
# Helper Functions
##############################################################################

print_header() {
    echo -e "\n${CYAN}========================================${NC}"
    echo -e "${CYAN}$1${NC}"
    echo -e "${CYAN}========================================${NC}\n"
}

print_success() {
    echo -e "${GREEN}✓ $1${NC}"
}

print_error() {
    echo -e "${RED}✗ $1${NC}"
}

print_info() {
    echo -e "${BLUE}ℹ $1${NC}"
}

print_warning() {
    echo -e "${YELLOW}⚠ $1${NC}"
}

print_step() {
    echo -e "\n${MAGENTA}>>> $1${NC}\n"
}

##############################################################################
# Authentication Functions
##############################################################################

# Simulate user login and generate tokens
authenticate_user() {
    local email=$1
    local password=$2
    
    print_step "Authenticating user: $email"
    
    # Check if user exists
    if [[ ! -v USERS[$email] ]]; then
        print_error "User not found: $email"
        return 1
    fi
    
    # Parse user data
    local user_data="${USERS[$email]}"
    local stored_password=$(echo "$user_data" | cut -d: -f1)
    local role=$(echo "$user_data" | cut -d: -f2)
    local tenant=$(echo "$user_data" | cut -d: -f3)
    
    # Verify password
    if [[ "$password" != "$stored_password" ]]; then
        print_error "Invalid password for user: $email"
        return 1
    fi
    
    # Get user permissions
    local permissions="${ROLE_PERMISSIONS[$role]}"
    
    # Generate user ID (simulate)
    local user_id=$(echo -n "$email" | md5sum | cut -d' ' -f1 | cut -c1-12)
    
    print_info "User authenticated successfully"
    print_info "Role: $role"
    print_info "Tenant: $tenant"
    print_info "Permissions: $permissions"
    
    # Generate access token
    print_info "Generating access token (expires in $ACCESS_TOKEN_EXPIRY)..."
    local access_token=$(uv run jwt-toolkit generate \
        --secret "$AUTH_SECRET" \
        --algorithm HS256 \
        --subject "$user_id" \
        --issuer "$API_ISSUER" \
        --audience "$API_AUDIENCE" \
        --expires-in "$ACCESS_TOKEN_EXPIRY" \
        --claims "{\"email\":\"$email\",\"role\":\"$role\",\"tenant\":\"$tenant\",\"permissions\":\"$permissions\",\"token_type\":\"access\"}")
    
    # Generate refresh token
    print_info "Generating refresh token (expires in $REFRESH_TOKEN_EXPIRY)..."
    local refresh_token=$(uv run jwt-toolkit generate \
        --secret "$REFRESH_SECRET" \
        --algorithm HS256 \
        --subject "$user_id" \
        --issuer "$API_ISSUER" \
        --audience "$API_AUDIENCE" \
        --expires-in "$REFRESH_TOKEN_EXPIRY" \
        --claims "{\"email\":\"$email\",\"token_type\":\"refresh\"}")
    
    # Store tokens
    echo "$access_token" > "$TEST_DIR/${email}_access_token.jwt"
    echo "$refresh_token" > "$TEST_DIR/${email}_refresh_token.jwt"
    
    # Store user context
    echo "$role" > "$TEST_DIR/${email}_role.txt"
    echo "$tenant" > "$TEST_DIR/${email}_tenant.txt"
    echo "$permissions" > "$TEST_DIR/${email}_permissions.txt"
    
    print_success "Tokens generated successfully"
    echo -e "\nAccess Token saved to: ${CYAN}$TEST_DIR/${email}_access_token.jwt${NC}"
    echo -e "Refresh Token saved to: ${CYAN}$TEST_DIR/${email}_refresh_token.jwt${NC}\n"
    
    return 0
}

# Validate and decode access token
validate_access_token() {
    local email=$1
    local token_file="$TEST_DIR/${email}_access_token.jwt"
    
    print_step "Validating access token for: $email"
    
    if [[ ! -f "$token_file" ]]; then
        print_error "No access token found for user: $email"
        print_info "Please authenticate first"
        return 1
    fi
    
    local token=$(cat "$token_file")
    
    # Validate token
    if uv run jwt-toolkit validate "$token" \
        --secret "$AUTH_SECRET" \
        --issuer "$API_ISSUER" \
        --audience "$API_AUDIENCE" 2>/dev/null; then
        
        print_success "Access token is valid"
        
        # Decode and display token
        echo -e "\n${BLUE}Token Details:${NC}"
        uv run jwt-toolkit decode "$token" --no-signature
        
        return 0
    else
        print_error "Access token is invalid or expired"
        print_warning "User needs to re-authenticate or refresh token"
        return 1
    fi
}

# Refresh access token using refresh token
refresh_access_token() {
    local email=$1
    local refresh_token_file="$TEST_DIR/${email}_refresh_token.jwt"
    
    print_step "Refreshing access token for: $email"
    
    if [[ ! -f "$refresh_token_file" ]]; then
        print_error "No refresh token found for user: $email"
        print_info "Please authenticate first"
        return 1
    fi
    
    local refresh_token=$(cat "$refresh_token_file")
    
    # Validate refresh token
    if ! uv run jwt-toolkit validate "$refresh_token" \
        --secret "$REFRESH_SECRET" \
        --issuer "$API_ISSUER" \
        --audience "$API_AUDIENCE" 2>/dev/null; then
        
        print_error "Refresh token is invalid or expired"
        print_warning "User must re-authenticate"
        return 1
    fi
    
    print_success "Refresh token is valid"
    
    # Get user data from stored context
    local role=$(cat "$TEST_DIR/${email}_role.txt")
    local tenant=$(cat "$TEST_DIR/${email}_tenant.txt")
    local permissions=$(cat "$TEST_DIR/${email}_permissions.txt")
    local user_id=$(echo -n "$email" | md5sum | cut -d' ' -f1 | cut -c1-12)
    
    # Generate new access token
    print_info "Generating new access token..."
    local new_access_token=$(uv run jwt-toolkit generate \
        --secret "$AUTH_SECRET" \
        --algorithm HS256 \
        --subject "$user_id" \
        --issuer "$API_ISSUER" \
        --audience "$API_AUDIENCE" \
        --expires-in "$ACCESS_TOKEN_EXPIRY" \
        --claims "{\"email\":\"$email\",\"role\":\"$role\",\"tenant\":\"$tenant\",\"permissions\":\"$permissions\",\"token_type\":\"access\"}")
    
    # Store new access token
    echo "$new_access_token" > "$TEST_DIR/${email}_access_token.jwt"
    
    print_success "Access token refreshed successfully"
    echo -e "\nNew Access Token saved to: ${CYAN}$TEST_DIR/${email}_access_token.jwt${NC}\n"
    
    return 0
}

# Check if user has specific permission
check_permission() {
    local email=$1
    local required_permission=$2
    
    print_step "Checking permission '$required_permission' for: $email"
    
    # First validate the access token
    if ! validate_access_token "$email" > /dev/null 2>&1; then
        print_error "Token validation failed"
        return 1
    fi
    
    # Get user permissions
    local permissions=$(cat "$TEST_DIR/${email}_permissions.txt")
    
    # Check if user has the required permission
    if echo "$permissions" | grep -q "$required_permission"; then
        print_success "User has permission: $required_permission"
        return 0
    else
        print_error "User does NOT have permission: $required_permission"
        print_info "User permissions: $permissions"
        return 1
    fi
}

# Simulate API request with authorization
simulate_api_request() {
    local email=$1
    local endpoint=$2
    local required_permission=$3
    
    print_step "Simulating API request: $endpoint"
    print_info "User: $email"
    print_info "Required Permission: $required_permission"
    
    # Validate token
    if ! validate_access_token "$email" > /dev/null 2>&1; then
        print_error "Authorization failed: Invalid or expired token"
        return 1
    fi
    
    # Check permission
    if check_permission "$email" "$required_permission" > /dev/null 2>&1; then
        print_success "API Request AUTHORIZED"
        print_info "Endpoint: $endpoint"
        return 0
    else
        print_error "API Request DENIED - Insufficient permissions"
        return 1
    fi
}

# Check tenant isolation
check_tenant_access() {
    local email=$1
    local target_tenant=$2
    
    print_step "Checking tenant access for: $email"
    print_info "Target Tenant: $target_tenant"
    
    local user_tenant=$(cat "$TEST_DIR/${email}_tenant.txt")
    
    if [[ "$user_tenant" == "$target_tenant" ]]; then
        print_success "User has access to tenant: $target_tenant"
        return 0
    else
        print_error "User does NOT have access to tenant: $target_tenant"
        print_info "User belongs to tenant: $user_tenant"
        return 1
    fi
}

# Revoke token (simulate)
revoke_token() {
    local email=$1
    
    print_step "Revoking tokens for: $email"
    
    rm -f "$TEST_DIR/${email}_access_token.jwt"
    rm -f "$TEST_DIR/${email}_refresh_token.jwt"
    
    print_success "Tokens revoked successfully"
    print_warning "User must re-authenticate to get new tokens"
}

# Cleanup test session
cleanup_session() {
    print_step "Cleaning up test session"
    rm -rf "$TEST_DIR"
    print_success "Test session cleaned up"
}

##############################################################################
# Test Scenarios
##############################################################################

run_basic_authentication_test() {
    print_header "TEST 1: Basic Authentication Flow"
    
    # Test successful login
    authenticate_user "admin@company.com" "admin_password"
    
    # Test failed login (wrong password)
    print_info "\nTesting with wrong password..."
    authenticate_user "admin@company.com" "wrong_password" || true
    
    # Test non-existent user
    print_info "\nTesting with non-existent user..."
    authenticate_user "nonexistent@company.com" "password" || true
}

run_token_validation_test() {
    print_header "TEST 2: Token Validation"
    
    # Authenticate users
    authenticate_user "developer@company.com" "dev_password"
    
    # Validate token
    validate_access_token "developer@company.com"
}

run_rbac_test() {
    print_header "TEST 3: Role-Based Access Control (RBAC)"
    
    # Authenticate different users
    authenticate_user "admin@company.com" "admin_password"
    authenticate_user "developer@company.com" "dev_password"
    authenticate_user "viewer@company.com" "viewer_password"
    
    echo -e "\n${BLUE}Testing Admin Access:${NC}"
    simulate_api_request "admin@company.com" "DELETE /api/users/123" "users:delete"
    
    echo -e "\n${BLUE}Testing Developer Access:${NC}"
    simulate_api_request "developer@company.com" "POST /api/deploy" "deploy:execute"
    
    echo -e "\n${BLUE}Testing Viewer Access (Should Fail):${NC}"
    simulate_api_request "viewer@company.com" "DELETE /api/users/123" "users:delete" || true
    
    echo -e "\n${BLUE}Testing Developer Without Admin Permission (Should Fail):${NC}"
    simulate_api_request "developer@company.com" "DELETE /api/users/123" "users:delete" || true
}

run_tenant_isolation_test() {
    print_header "TEST 4: Multi-Tenant Isolation"
    
    # Authenticate users from different tenants
    authenticate_user "admin@company.com" "admin_password"  # tenant-1
    authenticate_user "manager@company.com" "manager_password"  # tenant-2
    
    echo -e "\n${BLUE}Testing Tenant 1 User Access to Tenant 1:${NC}"
    check_tenant_access "admin@company.com" "tenant-1"
    
    echo -e "\n${BLUE}Testing Tenant 1 User Access to Tenant 2 (Should Fail):${NC}"
    check_tenant_access "admin@company.com" "tenant-2" || true
    
    echo -e "\n${BLUE}Testing Tenant 2 User Access to Tenant 2:${NC}"
    check_tenant_access "manager@company.com" "tenant-2"
}

run_token_refresh_test() {
    print_header "TEST 5: Token Refresh Flow"
    
    # Authenticate user
    authenticate_user "developer@company.com" "dev_password"
    
    print_info "\nWaiting 2 seconds to simulate time passage..."
    sleep 2
    
    # Refresh token
    refresh_access_token "developer@company.com"
    
    # Validate new token
    validate_access_token "developer@company.com"
}

run_expired_token_test() {
    print_header "TEST 6: Expired Token Handling"
    
    print_info "Generating token with 5 second expiry..."
    
    # Generate short-lived token manually
    local short_token=$(uv run jwt-toolkit generate \
        --secret "$AUTH_SECRET" \
        --algorithm HS256 \
        --subject "test-user" \
        --issuer "$API_ISSUER" \
        --audience "$API_AUDIENCE" \
        --expires-in 5 \
        --claims "{\"email\":\"test@company.com\",\"role\":\"viewer\"}")
    
    echo "$short_token" > "$TEST_DIR/short_lived_token.jwt"
    
    print_info "Validating token immediately (should succeed)..."
    uv run jwt-toolkit validate "$short_token" \
        --secret "$AUTH_SECRET" \
        --issuer "$API_ISSUER" \
        --audience "$API_AUDIENCE" || true
    
    print_info "\nWaiting 6 seconds for token to expire..."
    sleep 6
    
    print_info "Validating expired token (should fail)..."
    uv run jwt-toolkit validate "$short_token" \
        --secret "$AUTH_SECRET" \
        --issuer "$API_ISSUER" \
        --audience "$API_AUDIENCE" 2>&1 || true
    
    print_warning "Token has expired - user must refresh or re-authenticate"
}

run_token_revocation_test() {
    print_header "TEST 7: Token Revocation"
    
    # Authenticate user
    authenticate_user "viewer@company.com" "viewer_password"
    
    # Validate token (should work)
    print_info "\nValidating token before revocation..."
    validate_access_token "viewer@company.com" > /dev/null 2>&1 && print_success "Token is valid"
    
    # Revoke token
    revoke_token "viewer@company.com"
    
    # Try to validate again (should fail)
    print_info "\nTrying to validate after revocation..."
    validate_access_token "viewer@company.com" 2>&1 || true
}

run_complex_permission_test() {
    print_header "TEST 8: Complex Permission Scenarios"
    
    # Authenticate admin
    authenticate_user "admin@company.com" "admin_password"
    
    # Test multiple permissions
    echo -e "\n${BLUE}Testing various admin permissions:${NC}"
    
    check_permission "admin@company.com" "users:read"
    check_permission "admin@company.com" "users:write"
    check_permission "admin@company.com" "users:delete"
    check_permission "admin@company.com" "resources:read"
    check_permission "admin@company.com" "settings:write"
    
    echo -e "\n${BLUE}Testing permission admin doesn't have (should fail):${NC}"
    check_permission "admin@company.com" "deploy:execute" || true
}

##############################################################################
# Main Menu
##############################################################################

show_menu() {
    clear
    echo -e "${CYAN}"
    cat << "EOF"
     _____ _       _______   _______          _ _    _ _   
    |_   _| |     |__   __| |__   __|        | | |  (_) |  
      | | | |        | |       | | ___   ___ | | | ___| |_ 
      | | | |        | |       | |/ _ \ / _ \| | |/ / | __|
     _| |_| |____    | |       | | (_) | (_) | |   <| | |_ 
    |_____|______|   |_|       |_|\___/ \___/|_|_|\_\_|\__|
                                                            
    Production-Style Authentication Testing Suite
EOF
    echo -e "${NC}"
    echo "=========================================="
    echo "Test Scenarios:"
    echo "=========================================="
    echo "1. Basic Authentication Flow"
    echo "2. Token Validation"
    echo "3. Role-Based Access Control (RBAC)"
    echo "4. Multi-Tenant Isolation"
    echo "5. Token Refresh Flow"
    echo "6. Expired Token Handling"
    echo "7. Token Revocation"
    echo "8. Complex Permission Scenarios"
    echo "9. Run ALL Tests"
    echo ""
    echo "10. Manual Mode (Interactive)"
    echo "11. Cleanup Test Session"
    echo "0. Exit"
    echo "=========================================="
}

manual_mode() {
    print_header "Manual Mode - Interactive Testing"
    
    while true; do
        echo -e "\n${YELLOW}Available Commands:${NC}"
        echo "  login <email> <password>    - Authenticate user"
        echo "  validate <email>             - Validate access token"
        echo "  refresh <email>              - Refresh access token"
        echo "  permission <email> <perm>    - Check permission"
        echo "  api <email> <endpoint> <perm> - Simulate API request"
        echo "  tenant <email> <tenant-id>   - Check tenant access"
        echo "  revoke <email>               - Revoke user tokens"
        echo "  decode <email>               - Decode user's token"
        echo "  list                         - List available users"
        echo "  back                         - Return to main menu"
        echo ""
        echo -ne "${CYAN}manual>${NC} "
        read -r command args
        
        case $command in
            login)
                IFS=' ' read -r email password <<< "$args"
                authenticate_user "$email" "$password" || true
                ;;
            validate)
                validate_access_token "$args" || true
                ;;
            refresh)
                refresh_access_token "$args" || true
                ;;
            permission)
                IFS=' ' read -r email perm <<< "$args"
                check_permission "$email" "$perm" || true
                ;;
            api)
                IFS=' ' read -r email endpoint perm <<< "$args"
                simulate_api_request "$email" "$endpoint" "$perm" || true
                ;;
            tenant)
                IFS=' ' read -r email tenant <<< "$args"
                check_tenant_access "$email" "$tenant" || true
                ;;
            revoke)
                revoke_token "$args" || true
                ;;
            decode)
                local token_file="$TEST_DIR/${args}_access_token.jwt"
                if [[ -f "$token_file" ]]; then
                    uv run jwt-toolkit decode "$(cat "$token_file")"
                else
                    print_error "No token found for user: $args"
                fi
                ;;
            list)
                print_info "Available test users:"
                echo "  - admin@company.com (password: admin_password) [Role: admin, Tenant: tenant-1]"
                echo "  - developer@company.com (password: dev_password) [Role: developer, Tenant: tenant-1]"
                echo "  - viewer@company.com (password: viewer_password) [Role: viewer, Tenant: tenant-1]"
                echo "  - manager@company.com (password: manager_password) [Role: manager, Tenant: tenant-2]"
                ;;
            back)
                break
                ;;
            *)
                print_error "Unknown command: $command"
                ;;
        esac
    done
}

##############################################################################
# Main Program
##############################################################################

main() {
    # Check if jwt-toolkit is available
    if ! command -v uv &> /dev/null; then
        print_error "uv is not installed. Please install uv first."
        exit 1
    fi
    
    while true; do
        show_menu
        echo -ne "${GREEN}Select option [0-11]: ${NC}"
        read -r choice
        
        case $choice in
            1) run_basic_authentication_test ;;
            2) run_token_validation_test ;;
            3) run_rbac_test ;;
            4) run_tenant_isolation_test ;;
            5) run_token_refresh_test ;;
            6) run_expired_token_test ;;
            7) run_token_revocation_test ;;
            8) run_complex_permission_test ;;
            9)
                run_basic_authentication_test
                run_token_validation_test
                run_rbac_test
                run_tenant_isolation_test
                run_token_refresh_test
                run_expired_token_test
                run_token_revocation_test
                run_complex_permission_test
                print_header "ALL TESTS COMPLETED"
                ;;
            10) manual_mode ;;
            11) cleanup_session ;;
            0)
                print_info "Exiting..."
                exit 0
                ;;
            *)
                print_error "Invalid option"
                ;;
        esac
        
        echo -e "\n${YELLOW}Press Enter to continue...${NC}"
        read -r
    done
}

# Run main program
main
