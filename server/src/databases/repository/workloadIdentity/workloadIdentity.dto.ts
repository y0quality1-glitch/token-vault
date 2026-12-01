import { Transform, Type } from 'class-transformer';
import { ArrayMaxSize, IsArray, IsBoolean, IsIn, IsInt, IsObject, IsOptional, IsString, Length, MaxLength, MinLength, ValidateIf, ValidateNested } from 'class-validator';
import { WORKLOAD_LIMITS, type WorkloadIdentityKind } from '@token-vault/shared';
import { Check, trim } from '../common/validators';

class WorkloadBindingDto {
  @IsString({ message: 'Choose an agent' })
  @MinLength(1, { message: 'Choose an agent' })
  agentId!: string;

  @Transform(trim)
  @IsString({ message: 'Enter the subject (the token’s sub claim, * for any characters)' })
  @Length(1, 300, { message: 'Enter the subject (the token’s sub claim, * for any characters)' })
  subject!: string;

  @IsOptional()
  @IsObject()
  @Check((c: Record<string, unknown> | undefined) => (Object.values(c ?? {}).every((v) => typeof v === 'string') ? null : 'Claim conditions are text'))
  claims: Record<string, string> = {};

  @IsOptional()
  @IsString()
  @MaxLength(200)
  description?: string;
}

/** POST /workloadIdentity/save: registers a workload identity, or updates the one named by `id` (the service checks keys and bindings). */
export class WorkloadIdentityDto {
  @IsOptional()
  @IsString()
  id?: string;

  @Transform(trim)
  @IsString({ message: 'Name must be at least 3 characters' })
  @Length(3, 80, { message: 'Name must be at least 3 characters' })
  name!: string;

  @IsIn(['kubernetes', 'github_actions', 'oidc'])
  kind!: WorkloadIdentityKind;

  @Transform(trim)
  @IsString({ message: 'Enter the issuer (the tokens’ iss claim)' })
  @Length(1, 300, { message: 'Enter the issuer (the tokens’ iss claim)' })
  issuer!: string;

  @Transform(trim)
  @IsString({ message: 'Enter the audience the tokens are issued for' })
  @Length(1, 300, { message: 'Enter the audience the tokens are issued for' })
  audience!: string;

  @IsOptional()
  @ValidateIf((_o, v) => v !== null)
  @IsString()
  @MaxLength(WORKLOAD_LIMITS.MAX_JWKS_BYTES)
  jwks?: string | null;

  @IsOptional()
  @ValidateIf((_o, v) => v !== null)
  @IsString()
  @MaxLength(500)
  jwksUrl?: string | null;

  @IsOptional()
  @IsInt()
  maxTokenLifetimeSeconds?: number;

  @IsOptional()
  @IsInt()
  sessionTtlSeconds?: number;

  @IsArray()
  @ArrayMaxSize(WORKLOAD_LIMITS.MAX_BINDINGS)
  @ValidateNested({ each: true })
  @Type(() => WorkloadBindingDto)
  bindings!: WorkloadBindingDto[];

  @IsOptional()
  @IsBoolean()
  enabled?: boolean;
}

/** POST /workloadIdentity/testToken */
export class TestWorkloadTokenDto {
  @IsString()
  id!: string;

  @IsString({ message: 'Paste a token' })
  @Length(1, 16_384, { message: 'Paste a token' })
  token!: string;
}
