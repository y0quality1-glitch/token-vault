import { Transform } from 'class-transformer';
import { IsEmail, IsNotEmpty, IsObject, IsOptional, IsString, MaxLength, MinLength } from 'class-validator';
import { Check } from '../common/validators';

const email = ({ value }: { value: unknown }) => (typeof value === 'string' ? value.trim() : value);

export class LoginDto {
  @Transform(email)
  @IsEmail({}, { message: 'Enter a valid email address' })
  email!: string;

  @IsString({ message: 'Password is required' })
  @IsNotEmpty({ message: 'Password is required' })
  password!: string;
}

export class ForgotPasswordDto {
  @Transform(email)
  @IsEmail({}, { message: 'Enter a valid email address' })
  email!: string;
}

export class SelectOrganizationDto {
  @IsString()
  @MinLength(1)
  organizationId!: string;
}

/** POST /auth/mfa/verify, /auth/mfa/totp/confirm, /auth/mfa/disable, /auth/mfa/recoveryCodes: a TOTP or recovery code. */
export class MfaCodeDto {
  @IsString({ message: 'Enter the code' })
  @MinLength(6, { message: 'Enter the code' })
  @MaxLength(40)
  code!: string;
}

/** POST /auth/changePassword */
export class ChangePasswordDto {
  @IsString()
  @MinLength(1, { message: 'Enter your current password' })
  @MaxLength(200)
  currentPassword!: string;

  @IsString()
  @MinLength(1, { message: 'Enter a new password' })
  @MaxLength(200)
  newPassword!: string;
}

/** POST /auth/sessions/revoke */
export class SessionIdDto {
  @IsString()
  @MinLength(8)
  @MaxLength(64)
  id!: string;
}

/** POST /auth/mfa/verify: a TOTP or recovery code, or a passkey's signed response. */
export class MfaVerifyDto {
  @IsOptional()
  @IsString()
  @MaxLength(40)
  code?: string;

  @IsOptional()
  @IsObject()
  @Check((_v: unknown, o: { code?: unknown; passkey?: unknown }) => (o.code || o.passkey ? null : 'Enter a code, or use a passkey'))
  passkey?: Record<string, unknown>;
}

/** POST /auth/mfa/passkey/register */
export class PasskeyRegisterDto {
  @IsObject()
  response!: Record<string, unknown>;

  @IsOptional()
  @IsString()
  @MaxLength(60)
  name?: string;
}

/** POST /auth/mfa/passkey/rename */
export class PasskeyRenameDto {
  @IsString()
  @MinLength(1)
  @MaxLength(400)
  id!: string;

  @IsString()
  @MinLength(1, { message: 'Enter a name' })
  @MaxLength(60)
  name!: string;
}

/** POST /auth/mfa/passkey/remove */
export class PasskeyIdDto {
  @IsString()
  @MinLength(1)
  @MaxLength(400)
  id!: string;
}
