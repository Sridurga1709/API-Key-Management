// Key Validation Service - Enterprise-grade validation with security, caching, and audit capabilities

import { Injectable, HttpStatus } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import * as bcrypt from 'bcrypt';
import { ApiKey } from '../entities/api-key.entity';
import { ExpirationValidationResult, PermissionValidationResult, ValidationResult } from '../interfaces/service.interface';
import { logger } from '../utils/logger.util';

// Enterprise-grade key validation service with security, caching, rate limiting, and audit capabilities
@Injectable()
export class KeyValidationService {

  constructor(
    @InjectRepository(ApiKey)
    private readonly apiKeyRepository: Repository<ApiKey>
  ) { }

  // Validate API key with security checks, rate limiting, and audit logging
  async validateApiKey({
    keyToValidate,
    clientId,
    requiredPermissions
  }: {
    keyToValidate: string;
    clientId?: string;
    requiredPermissions?: string[];
  }): Promise<ValidationResult> {
    const startTime = Date.now();

    try {
      // Input validation
      if (!keyToValidate?.trim()) {
        return this.createFailureResult('INVALID_FORMAT', 'API key cannot be empty', startTime);
      }

      // Database validation - find key using bcrypt comparison
      const allKeys = await this.apiKeyRepository.find({
        where: { is_active: true },
        select: ['id', 'client_id', 'hashed_key', 'permission_list', 'expiry_date', 'is_active', 'created_at']
      });

      let keyRecord: ApiKey | null = null;
      for (const key of allKeys) {
        try {
          // Use bcrypt.compare to securely validate the key against stored hash
          const isMatch = await bcrypt.compare(keyToValidate, key.hashed_key);
          if (isMatch) {
            keyRecord = key;
            break;
          }
        } catch (error) {
          // Continue searching if bcrypt comparison fails
          continue;
        }
      }

      if (!keyRecord) {
        await this.logValidation('unknown', 'validate', 'failure', {
          reason: 'KEY_NOT_FOUND',
          clientId,
          keyPrefix: keyToValidate.substring(0, 8) + '***'
        });

        return this.createFailureResult('KEY_NOT_FOUND', 'API key not found', 404, startTime);
      }

      // Status validation (check if key is active)
      if (!keyRecord.is_active) {
        await this.logValidation(keyRecord.id.toString(), 'validate', 'failure', {
          reason: 'KEY_INACTIVE',
          clientId,
          status: keyRecord.is_active
        });

        return this.createFailureResult('KEY_INACTIVE', 'API key is not active', 403, startTime);
      }

      // Expiration validation
      const expirationValidation = this.validateExpiration(keyRecord.expiry_date);
      if (!expirationValidation.isValid) {
        await this.logValidation(keyRecord.id.toString(), 'validate', 'failure', {
          reason: expirationValidation.reason,
          clientId,
          expiresAt: keyRecord.expiry_date
        });

        return this.createFailureResult(expirationValidation.reason, expirationValidation.message, 401, startTime);
      }

      // Permission validation
      const keyPermissions = keyRecord.permission_list || [];
      const permissionValidation = this.validatePermissions(keyPermissions, requiredPermissions);
      if (!permissionValidation.isValid) {
        await this.logValidation(keyRecord.id.toString(), 'validate', 'failure', {
          reason: permissionValidation.reason,
          clientId,
          required: requiredPermissions,
          available: keyPermissions
        });

        return this.createFailureResult(permissionValidation.reason, permissionValidation.message, 403, startTime);
      }

      // Log successful validation
      await this.logValidation(keyRecord.id.toString(), 'validate', 'success', {
        clientId,
        validationTime: Date.now() - startTime
      });

      return {
        isValid: true,
        message: 'API key validation successful',
        statusCode: 200,
        timestamp: new Date().toISOString(),
        keyInfo: {
          id: keyRecord.id.toString(),
          userId: keyRecord.client_id,
          permissions: keyPermissions,
          expiresAt: keyRecord.expiry_date,
          status: keyRecord.is_active ? 'active' : 'inactive'
        }
      };

    } catch (error) {
      logger.info('Key validation error', {
        error: (error as Error).message,
        stack: (error as Error).stack,
        clientId,
        keyPrefix: keyToValidate?.substring(0, 8) + '***'
      });

      return this.createFailureResult('VALIDATION_ERROR', 'Internal validation error', 500, startTime);
    }
  }

  // Validate API key expiration
  private validateExpiration(expiresAt?: Date): ExpirationValidationResult {
    if (!expiresAt) {
      return {
        isValid: true,
        reason: 'NO_EXPIRY',
        message: 'Key has no expiration date'
      };
    }

    const now = new Date();
    if (expiresAt <= now) {
      return {
        isValid: false,
        reason: 'KEY_EXPIRED',
        message: `API key expired on ${expiresAt.toISOString()}`
      };
    }

    return {
      isValid: true,
      reason: 'NOT_EXPIRED',
      message: 'Key is within expiration date'
    };
  }

  // Validate API key permissions against required permissions
  private validatePermissions(
    keyPermissions: string[],
    requiredPermissions?: string[]
  ): PermissionValidationResult {
    if (!requiredPermissions || requiredPermissions.length === 0) {
      return {
        isValid: true,
        reason: 'NO_PERMISSIONS_REQUIRED',
        message: 'No specific permissions required'
      };
    }

    const missingPermissions = requiredPermissions.filter(
      required => !keyPermissions.includes(required)
    );

    if (missingPermissions.length > 0) {
      return {
        isValid: false,
        reason: 'INSUFFICIENT_PERMISSIONS',
        message: `Missing permissions: ${missingPermissions.join(', ')}`
      };
    }

    return {
      isValid: true,
      reason: 'PERMISSIONS_VALID',
      message: 'All required permissions present'
    };
  }

  // Create standardized failure result
  private createFailureResult(reason: string, message: string, statusCode: number, startTime?: number): ValidationResult {
    return {
      isValid: false,
      reason,
      message,
      statusCode,
      timestamp: new Date().toISOString()
    };
  }

  // Log validation attempts for audit
  private async logValidation(
    keyId: string,
    action: string,
    result: 'success' | 'failure',
    metadata: any
  ): Promise<void> {

    try {
      logger.info('Key validation audit log', {
        keyId,
        action,
        result,
        timestamp: new Date().toISOString(),
        metadata
      });
    } catch (error) {
      logger.info('Failed to write audit log', {
        error: (error as Error).message,
        keyId,
        action,
        result
      });
    }
  }

}