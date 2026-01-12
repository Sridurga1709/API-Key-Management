// API Key Entity for TypeORM database operations

import { Entity, PrimaryGeneratedColumn, Column, CreateDateColumn, UpdateDateColumn, Index } from 'typeorm';

// TypeORM entity for API key records in the database
@Entity('api_keys')
export class ApiKey {
  // Primary key for the API key record
  @PrimaryGeneratedColumn()
  id!: number;

  // ID of the user who owns this API key
  @Column()
  user_id!: number;

  // Bcrypt hash of the API key for secure storage and validation
  @Index('idx_api_key_hash')
  @Column({ unique: true })
  hashed_key!: string;

  // Array of permissions associated with this API key (stored as JSONB)
  @Column({ type: 'jsonb' })
  permission_list!: string[];

  // Expiration date for this API key
  @Column({ type: 'timestamp' })
  expiry_date!: Date;

  // Active status flag for the API key
  @Column({ default: true })
  is_active!: boolean;

  // Identifier of who created this API key
  @Column()
  created_by!: string;

  // Timestamp when the API key record was created
  @CreateDateColumn()
  created_at!: Date;

  // Timestamp when the API key record was last updated
  @UpdateDateColumn()
  updated_at!: Date;

  // Optional comments or notes about this API key
  @Column({ nullable: true })
  comments!: string;
}
