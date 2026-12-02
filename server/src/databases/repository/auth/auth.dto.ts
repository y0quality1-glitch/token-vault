import { Transform } from 'class-transformer';
import { IsEmail, IsNotEmpty, IsString, MaxLength, MinLength } from 'class-validator';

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
