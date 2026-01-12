# Key Manager Library Usage

This library provides comprehensive API key management functionality for NestJS applications.

## Installation

```bash
npm install key-manager-lib
```

## Basic Setup

```typescript
import { Module } from '@nestjs/common';
import { KeyManagerModule } from 'key-manager-lib';

@Module({
  imports: [KeyManagerModule],
})
export class AppModule {}
```

## Usage Examples

### 1. Create an API Key

```typescript
import { Controller, Post, Body, Req } from '@nestjs/common';
import { KeyManagerService, CreateApiKeyDto } from 'key-manager-lib';
import { Request } from 'express';

@Controller('api/keys')
export class KeyController {
  constructor(private readonly keyManager: KeyManagerService) {}

  @Post()
  async createKey(@Body() createKeyDto: CreateApiKeyDto, @Req() req: Request) {
    return await this.keyManager.createApiKey(createKeyDto, req);
  }
}
```

**Request Body:**
```json
{
  "user_id": 123,
  "permissions": ["read", "write", "admin"],
  "expires_at": "2025-12-31T23:59:59.000Z",
  "comments": "My API Key"
}
```

**Response:**
```json
{
  "success": true,
  "message": "API key created successfully",
  "data": {
    "key_id": "1",
    "raw_key": "ak_abc123...",
    "user_id": 123,
    "permissions": ["read", "write", "admin"],
    "comments": "My API Key",
    "created_at": "2025-12-12T10:00:00.000Z",
    "expires_at": "2025-12-31T23:59:59.000Z",
    "status": "active"
  },
  "timestamp": "2025-12-12T10:00:00.000Z",
  "requestId": "abc123"
}
```

### 2. Validate an API Key

```typescript
@Post('validate')
async validateKey(@Body() validateKeyDto: ValidateApiKeyDto) {
  return await this.keyManager.validateKey(validateKeyDto);
}
```

**Request Body:**
```json
{
  "api_key": "ak_abc123...",
  "required_permissions": ["read"]
}
```

### 3. Revoke an API Key

```typescript
@Put(':id/revoke')
async revokeKey(@Param('id') id: string) {
  return await this.keyManager.revokeKey(id);
}
```

### 4. List API Keys

```typescript
@Get()
async listKeys(@Query() query: ListKeysQueryDto, @Req() req: Request) {
  return await this.keyManager.listKeys(query, req);
}
```

**Query Parameters:**
- `user_id` (optional): Filter by user ID
- `status` (optional): Filter by status (active, revoked, expired)
- `limit` (optional): Number of results (default: 50, max: 100)
- `offset` (optional): Pagination offset (default: 0)

## Error Handling

All methods return structured error responses with appropriate HTTP status codes:

```json
{
  "error": "Bad Request",
  "message": "expires_at must be in the future",
  "code": "EXPIRY_DATE_PAST",
  "timestamp": "2025-12-12T10:00:00.000Z"
}
```

## Features

- ✅ Secure API key generation using bcrypt
- ✅ Comprehensive validation with permission checking
- ✅ Key revocation functionality
- ✅ Pagination support for listing keys
- ✅ Detailed logging and request tracking
- ✅ Error handling with structured responses
- ✅ TypeScript support with full type definitions
- ✅ Integration with NestJS and TypeORM

## Important Notes

1. The `raw_key` is only returned during key creation - store it securely as it cannot be retrieved later
2. All timestamps are in ISO 8601 format
3. Request IDs are automatically generated for tracking and debugging
4. The library includes comprehensive logging for audit trails
5. Environment-specific error details are only shown in development mode