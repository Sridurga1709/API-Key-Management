// Data Transfer Object interfaces for API requests and responses

// DTO for creating a new API key
export interface CreateApiKeyDto {
  user_id: number;
  permissions?: string[]; // Optional array of permissions
  expires_at?: string; // Optional expiration date in ISO 8601 format
  comments?: string; // Optional human-readable comments
}

// DTO for validating an API key
export interface ValidateApiKeyDto {
  api_key: string; // The API key to validate (format: 'ak_...')
  required_permissions?: string[]; // Optional required permissions
}

// DTO for querying/listing API keys
export interface ListKeysQueryDto {
  user_id?: number; // Optional user ID filter
  status?: string; // Optional status filter ('active', 'revoked', 'expired')
  t?: number; // Maximum number of results (default: 50, max: 100)
  offset?: number; // Number of results to skip for pagination
}