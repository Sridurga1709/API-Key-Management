import { Injectable, HttpException, HttpStatus } from '@nestjs/common';
import { Repository } from 'typeorm';
import { InjectRepository } from '@nestjs/typeorm';
import { Request } from 'express';
import { ApiKey } from './entities/api-key.entity';
import { CreateApiKeyDto, ValidateApiKeyDto, ListKeysQueryDto } from './interfaces/dto.interface';
import { KeyGenerationParams } from './interfaces/service.interface';
import { logger } from './utils/logger.util';
import { ApiKeyModel, createApiKeyModel } from './models/api-key.model';
import { KeyGenerationService } from './services/key-generation.service';
import { KeyValidationService } from './services/key-validation.service';

// Main service for API key management
@Injectable()
export class KeyManagerService {
  private keyGenerationService = new KeyGenerationService(this.apiKeyRepo);
  private keyValidationService = new KeyValidationService(this.apiKeyRepo);
  private apiKeyModel: ApiKeyModel;

  constructor(
    @InjectRepository(ApiKey)
    private readonly apiKeyRepo: Repository<ApiKey>
  ) {
    this.apiKeyModel = createApiKeyModel(this.apiKeyRepo);
  }

  // Create API key with validation
  async createApiKey(createKeyDto: CreateApiKeyDto, req?: Request) {
    const startTime = Date.now();

    try {
      const { user_id, permissions = [], expires_at, comments } = createKeyDto;
      logger.info('API key creation initiated', {
        userId: user_id,
        permissions: permissions?.length || 0,
        hasExpiry: !!expires_at,
        comments: !!comments,
        endpoint: 'POST /api/keys',
      });

      // Validate expiry date
      let expiryDate: Date | null = null;
      if (expires_at) {
        expiryDate = new Date(expires_at);

        // Check for invalid date
        if (isNaN(expiryDate.getTime())) {
          throw new HttpException(
            {
              error: 'Bad Request',
              message: 'expires_at must be a valid ISO date string',
              code: 'INVALID_EXPIRY_DATE',
              timestamp: new Date().toISOString(),
            },
            HttpStatus.BAD_REQUEST,
          );
        }

        // Check for past date
        if (expiryDate <= new Date()) {
          throw new HttpException(
            {
              error: 'Bad Request',
              message: 'expires_at must be in the future',
              code: 'EXPIRY_DATE_PAST',
              timestamp: new Date().toISOString(),
            },
            HttpStatus.BAD_REQUEST,
          );
        }
      }

      const generationParams: KeyGenerationParams = {
        userId: user_id,
        permissions,
        expiresAt: expiryDate,
      };

      const result = await this.keyGenerationService.generateApiKey(generationParams);
      const duration = Date.now() - startTime;
      logger.logOperation('api_key_create', true, {
        userId: user_id,
        keyId: result.keyId,
        duration,
        permissions: result.permissions,
        hasExpiry: !!result.expiresAt,
        endpoint: 'POST /api/keys',
      });

      return {
        success: true,
        message: 'API key created successfully',
        data: {
          key_id: result.keyId,
          raw_key: result.rawKey,
          user_id: result.userId,
          permissions: result.permissions,
          comments: comments || null,
          created_at: result.createdAt,
          expires_at: result.expiresAt,
          status: result.status,
        },
        timestamp: new Date().toISOString(),
      };
    } catch (error) {
      const duration = Date.now() - startTime;
      const errorMessage = error instanceof Error ? error.message : 'Unknown error';

      logger.logOperation('api_key_create', false, {
        userId: createKeyDto.user_id,
        duration,
        error: errorMessage,
        endpoint: 'POST /api/keys',
      });

      if (error instanceof HttpException) {
        throw error;
      }

      throw new HttpException(
        {
          error: 'Internal Server Error',
          message: 'Failed to create API key',
          code: 'KEY_CREATION_ERROR',
          timestamp: new Date().toISOString(),
          ...(process.env.NODE_ENV === 'development' && { details: errorMessage }),
        },
        HttpStatus.INTERNAL_SERVER_ERROR,
      );
    }
  }

  // Validate API key and check permissions
  async validateKey(validateKeyDto: ValidateApiKeyDto) {
    const startTime = Date.now();

    logger.logOperation('api_key_validate_start', true, {
      endpoint: 'POST /keys/validate',
      requiredPermissions: validateKeyDto.required_permissions,
      hasApiKey: !!validateKeyDto.api_key,
      timestamp: new Date().toISOString(),
    });

    try {
      const { api_key, required_permissions = [] } = validateKeyDto;

      const validationResult = await this.keyValidationService.validateApiKey({
        keyToValidate: api_key,
        requiredPermissions: required_permissions,
        clientId: 'key-manager-service'
      });

      const duration = Date.now() - startTime;

      if (validationResult.isValid) {
        logger.logOperation('api_key_validate', true, {
          keyId: validationResult.keyInfo?.id,
          userId: validationResult.keyInfo?.userId,
          permissions: validationResult.keyInfo?.permissions,
          requiredPermissions: required_permissions,
          duration,
          endpoint: 'POST /keys/validate',
        });

        return {
          success: true,
          message: 'API key is valid',
          code: 'KEY_VALID',
          data: {
            key_id: validationResult.keyInfo?.id,
            user_id: validationResult.keyInfo?.userId,
            permissions: validationResult.keyInfo?.permissions,
            required_permissions: required_permissions,
            has_required_permissions: true,
            expires_at: validationResult.keyInfo?.expiresAt,
            status: validationResult.keyInfo?.status,
          },
          timestamp: validationResult.timestamp,
        };
      } else {
        logger.logOperation('api_key_validate', false, {
          reason: validationResult.reason,
          requiredPermissions: required_permissions,
          statusCode: validationResult.statusCode,
          duration,
          endpoint: 'POST /keys/validate',
        });

        throw new HttpException(
          {
            success: false,
            message: validationResult.message,
            code: validationResult.reason,
            data: {
              api_key: '***masked***',
              required_permissions: required_permissions,
              has_required_permissions: false,
              validation_failed_reason: validationResult.reason,
            },
            timestamp: validationResult.timestamp,
            ...(validationResult.details && { details: validationResult.details }),
          },
          validationResult.statusCode,
        );
      }
    } catch (error) {
      const duration = Date.now() - startTime;
      const errorMessage = error instanceof Error ? error.message : 'Unknown validation error';

      logger.logOperation('api_key_validate', false, {
        duration,
        error: errorMessage,
        endpoint: 'POST /keys/validate',
        requiredPermissions: validateKeyDto.required_permissions,
        hasApiKey: !!validateKeyDto.api_key,
      });

      if (error instanceof HttpException) {
        throw error;
      }

      throw new HttpException(
        {
          error: 'Internal Server Error',
          message: 'Validation service error',
          code: 'VALIDATION_SERVICE_ERROR',
          timestamp: new Date().toISOString(),
          ...(process.env.NODE_ENV === 'development' && { details: errorMessage }),
        },
        HttpStatus.INTERNAL_SERVER_ERROR,
      );
    }
  }

  // Revoke API key
  async revokeKey(id: string) {
    const startTime = Date.now();

    logger.logOperation('api_key_revoke_start', true, {
      keyId: id,
      endpoint: 'PUT /keys/:id/revoke',
      timestamp: new Date().toISOString(),
    });

    try {
      if (!id) {
        throw new HttpException(
          {
            error: 'Bad Request',
            message: 'Key ID is required',
            code: 'MISSING_KEY_ID',
            timestamp: new Date().toISOString(),
          },
          HttpStatus.BAD_REQUEST,
        );
      }

      const updatedKey = await this.apiKeyModel.updateStatus(parseInt(id), false); // false = inactive/revoked
      const duration = Date.now() - startTime;

      if (!updatedKey) {
        logger.logOperation('api_key_revoke', false, {
          keyId: id,
          reason: 'Key not found',
          duration,
          endpoint: 'PUT /keys/:id/revoke',
        });

        throw new HttpException(
          {
            error: 'Not Found',
            message: 'API key not found',
            code: 'KEY_NOT_FOUND',
            timestamp: new Date().toISOString(),
          },
          HttpStatus.NOT_FOUND,
        );
      }

      logger.logOperation('api_key_revoke', true, {
        keyId: updatedKey.id,
        userId: updatedKey.user_id,
        previousStatus: 'active',
        newStatus: updatedKey.is_active ? 'active' : 'revoked',
        duration,
        endpoint: 'PUT /keys/:id/revoke',
      });

      return {
        success: true,
        message: 'API key revoked successfully',
        data: {
          key_id: updatedKey.id,
          user_id: updatedKey.user_id,
          status: updatedKey.is_active ? 'active' : 'revoked',
          revoked_at: new Date().toISOString(),
        },
        timestamp: new Date().toISOString(),
      };
    } catch (error) {
      const duration = Date.now() - startTime;
      const errorMessage = error instanceof Error ? error.message : 'Unknown revocation error';

      logger.logOperation('api_key_revoke', false, {
        keyId: id,
        duration,
        error: errorMessage,
        endpoint: 'PUT /keys/:id/revoke',
      });

      if (error instanceof HttpException) {
        throw error;
      }

      throw new HttpException(
        {
          error: 'Internal Server Error',
          message: 'Failed to revoke API key',
          code: 'KEY_REVOCATION_ERROR',
          timestamp: new Date().toISOString(),
          ...(process.env.NODE_ENV === 'development' && { details: errorMessage }),
        },
        HttpStatus.INTERNAL_SERVER_ERROR,
      );
    }
  }

  // List all API keys
  async listKeys(req?: Request) {
    const startTime = Date.now();

    logger.logOperation('api_key_list_start', true, {
      endpoint: 'GET /keys',
      timestamp: new Date().toISOString(),
    });

    try {
      // Fetch all keys from the model
      const result = await this.apiKeyModel.findAll({});

      const duration = Date.now() - startTime;

      logger.logOperation('api_key_list', true, {
        totalKeys: result.total,
        returnedKeys: result.keys.length,
        duration,
        endpoint: 'GET /keys',
      });

      return {
        success: true,
        message: 'API keys retrieved successfully',
        data: {
          keys: result.keys.map((key: ApiKey) => ({
            id: key.id,
            user_id: key.user_id,
            permissions: key.permission_list,
            comments: key.comments ? key.comments.split('Key: ')[1]?.split('.')[0] : null,
            created_at: key.created_at,
            expires_at: key.expiry_date,
            status: key.is_active ? 'active' : 'inactive',
          })),
        },
        timestamp: new Date().toISOString(),
      };
    } catch (error) {
      const duration = Date.now() - startTime;
      const errorMessage = error instanceof Error ? error.message : 'Unknown list error';

      logger.logOperation('api_key_list', false, {
        duration,
        error: errorMessage,
        endpoint: 'GET /keys',
      });

      throw new HttpException(
        {
          error: 'Internal Server Error',
          message: 'Failed to list API keys',
          code: 'KEY_LISTING_ERROR',
          timestamp: new Date().toISOString(),
          ...(process.env.NODE_ENV === 'development' && { details: errorMessage }),
        },
        HttpStatus.INTERNAL_SERVER_ERROR,
      );
    }
  }
}