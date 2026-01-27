import { Injectable, HttpException, HttpStatus } from '@nestjs/common';
import { Repository } from 'typeorm';
import { InjectRepository } from '@nestjs/typeorm';
import { Request } from 'express';
import * as crypto from 'crypto';
import { ApiKey } from './entities/api-key.entity';
import { SaInfo } from './entities/sa-info.entity';
import { CreateApiKeyDto, ValidateApiKeyDto, UpdateApiKeyDto, ListKeysQueryDto } from './interfaces/dto.interface';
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
    private readonly apiKeyRepo: Repository<ApiKey>,
    @InjectRepository(SaInfo)
    private readonly saInfoRepo: Repository<SaInfo>
  ) {
    this.apiKeyModel = createApiKeyModel(this.apiKeyRepo);
  }

  // Create API key with validation
  async createApiKey(createKeyDto: CreateApiKeyDto, req?: Request) {
    const startTime = Date.now();

    try {
      const { user_id, name, permissions = [], expires_at, description, is_active = true } = createKeyDto;
      logger.info('API key creation initiated', {
        userId: user_id,
        name,
        permissions: permissions?.length || 0,
        hasExpiry: !!expires_at,
        description: !!description,
        isActive: is_active,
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

      // Step 1: Check if sa_info record exists for user_id
      let saInfo = await this.saInfoRepo.findOne({ where: { user_id } });
      
      // Step 2: If not present, create sa_info record
      if (!saInfo) {
        logger.info('Creating new sa_info record', { userId: user_id });
        
        // Generate base64 encoded random bytes for client_secret
        const randomBytes = crypto.randomBytes(32);
        const clientSecret = randomBytes.toString('base64');
        
        const newSaInfo = this.saInfoRepo.create({
          user_id,
          client_secret: clientSecret,
          description: description,
          created_by: 'key-manager-service',
        });
        
        saInfo = await this.saInfoRepo.save(newSaInfo);
        logger.info('sa_info record created', { saInfoId: saInfo.id, userId: user_id });
      } else {
        logger.info('Using existing sa_info record', { saInfoId: saInfo.id, userId: user_id });
      }

      // Step 3: Create API key with client_id referencing sa_info id
      const generationParams: KeyGenerationParams = {
        userId: saInfo.id, // Use sa_info id as client_id
        permissions,
        expiresAt: expiryDate,
      };

      const result = await this.keyGenerationService.generateApiKey(generationParams);
      
      // Update the API key with name, description, and is_active
      await this.apiKeyRepo.update(result.keyId, {
        name,
        description: description,
        is_active,
      });

      const duration = Date.now() - startTime;
      logger.logOperation('api_key_create', true, {
        userId: user_id,
        clientId: saInfo.id,
        keyId: result.keyId,
        name,
        duration,
        permissions: result.permissions,
        hasExpiry: !!result.expiresAt,
        isActive: is_active,
        endpoint: 'POST /api/keys',
      });

      return {
        success: true,
        message: 'API key created successfully',
        data: {
          key_id: result.keyId,
          raw_key: result.rawKey,
          user_id,
          client_id: saInfo.id,
          name,
          permissions: result.permissions,
          description: description || null,
          is_active,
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
      clientId: validateKeyDto.client_id,
      timestamp: new Date().toISOString(),
    });

    try {
      const { client_id, client_secret, api_key, required_permissions = [] } = validateKeyDto;

      // Step 1: Check if client_id exists in sa_info
      const saInfo = await this.saInfoRepo.findOne({ where: { id: client_id } });
      
      if (!saInfo) {
        throw new HttpException(
          {
            success: false,
            message: 'Invalid client credentials',
            code: 'INVALID_CLIENT_ID',
            timestamp: new Date().toISOString(),
          },
          HttpStatus.UNAUTHORIZED,
        );
      }

      // Step 2: Verify client_secret
      if (saInfo.client_secret !== client_secret) {
        throw new HttpException(
          {
            success: false,
            message: 'Invalid client credentials',
            code: 'INVALID_CLIENT_SECRET',
            timestamp: new Date().toISOString(),
          },
          HttpStatus.UNAUTHORIZED,
        );
      }

      // Step 3: Validate the API key
      const validationResult = await this.keyValidationService.validateApiKey({
        keyToValidate: api_key,
        requiredPermissions: required_permissions,
        clientId: client_id
      });

      const duration = Date.now() - startTime;

      if (!validationResult.isValid) {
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

      logger.logOperation('api_key_validate', true, {
        keyId: validationResult.keyInfo?.id,
        userId: saInfo.user_id,
        clientId: client_id,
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
          user_id: saInfo.user_id,
          client_id: saInfo.id,
          permissions: validationResult.keyInfo?.permissions,
          required_permissions: required_permissions,
          has_required_permissions: true,
          expires_at: validationResult.keyInfo?.expiresAt,
          status: validationResult.keyInfo?.status,
        },
        timestamp: validationResult.timestamp,
      };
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

  // Update API key expiry and active status
  async updateApiKey(id: string, updateKeyDto: UpdateApiKeyDto) {
    const startTime = Date.now();

    logger.logOperation('api_key_update_start', true, {
      keyId: id,
      endpoint: 'PUT /keys/:id',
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

      const { expires_at, is_active } = updateKeyDto;

      // Validate at least one field is provided
      if (expires_at === undefined && is_active === undefined) {
        throw new HttpException(
          {
            error: 'Bad Request',
            message: 'At least one field (expires_at or is_active) must be provided',
            code: 'MISSING_UPDATE_FIELDS',
            timestamp: new Date().toISOString(),
          },
          HttpStatus.BAD_REQUEST,
        );
      }

      // Find the existing key
      const existingKey = await this.apiKeyRepo.findOne({ where: { id: parseInt(id) } });
      
      if (!existingKey) {
        logger.logOperation('api_key_update', false, {
          keyId: id,
          reason: 'Key not found',
          duration: Date.now() - startTime,
          endpoint: 'PUT /keys/:id',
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

      // Prepare update data
      const updateData: any = {};

      // Validate and set expiry date if provided
      if (expires_at !== undefined) {
        const expiryDate = new Date(expires_at);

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

        updateData.expiry_date = expiryDate;
      }

      // Set is_active if provided
      if (is_active !== undefined) {
        updateData.is_active = is_active;
      }

      // Add updated_by audit field
      updateData.updated_by = 'key-manager-service';

      // Perform the update
      await this.apiKeyRepo.update(parseInt(id), updateData);

      // Fetch the updated key
      const updatedKey = await this.apiKeyRepo.findOne({ where: { id: parseInt(id) } });
      const duration = Date.now() - startTime;

      logger.logOperation('api_key_update', true, {
        keyId: updatedKey!.id,
        clientId: updatedKey!.client_id,
        updatedFields: Object.keys(updateData),
        duration,
        endpoint: 'PUT /keys/:id',
      });

      return {
        success: true,
        message: 'API key updated successfully',
        data: {
          key_id: updatedKey!.id,
          client_id: updatedKey!.client_id,
          name: updatedKey!.name,
          permissions: updatedKey!.permission_list,
          description: updatedKey!.description,
          is_active: updatedKey!.is_active,
          expires_at: updatedKey!.expiry_date,
          status: updatedKey!.is_active ? 'active' : 'inactive',
          updated_at: updatedKey!.updated_at,
        },
        timestamp: new Date().toISOString(),
      };
    } catch (error) {
      const duration = Date.now() - startTime;
      const errorMessage = error instanceof Error ? error.message : 'Unknown update error';

      logger.logOperation('api_key_update', false, {
        keyId: id,
        duration,
        error: errorMessage,
        endpoint: 'PUT /keys/:id',
      });

      if (error instanceof HttpException) {
        throw error;
      }

      throw new HttpException(
        {
          error: 'Internal Server Error',
          message: 'Failed to update API key',
          code: 'KEY_UPDATE_ERROR',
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
        clientId: updatedKey.client_id,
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
          client_id: updatedKey.client_id,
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
            client_id: key.client_id,
            permissions: key.permission_list,
            description: key.description,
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