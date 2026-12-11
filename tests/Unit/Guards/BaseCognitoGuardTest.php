<?php

/*
 * This file is part of AWS Cognito Auth solution.
 *
 * (c) EllaiSys <ellaisys@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Ellaisys\Cognito\Tests\Unit\Guards;

use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Log;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\CoversTrait;

use Ellaisys\Cognito\AwsCognitoClaim;
use Ellaisys\Cognito\Tests\TestCase;
use Ellaisys\Cognito\Guards\Traits\BaseCognitoGuard;
use Ellaisys\Cognito\Exceptions\NoLocalUserException;

#[Group('unit'), Group('guard')]
#[CoversTrait(BaseCognitoGuard::class)]
class BaseCognitoGuardTest extends TestCase
{
    /**
     * Test that a Cognito user with no local record is logged with its sub and username.
     */
    #[Test]
    public function test_no_local_user_is_logged_with_the_cognito_account(): void
    {
        Config::set('cognito.add_missing_local_user', false);
        Log::spy();

        $claim = $this->createStub(AwsCognitoClaim::class);
        $claim->method('getSub')->willReturn('b1f2c3d4-sub');
        $claim->method('getUsername')->willReturn('b1f2c3d4-username');

        $provider = $this->createStub(UserProvider::class);
        $provider->method('retrieveByCredentials')->willReturn(null);

        $guard = new class($provider, $claim) {
            use BaseCognitoGuard;

            public function __construct(protected $provider, protected $claim) {}

            public function findLocalUser(array $credentials)
            {
                return $this->hasValidLocalCredentials(collect($credentials));
            }
        };

        try {
            $guard->findLocalUser(['sub' => 'b1f2c3d4-sub']);
            $this->fail('Expected NoLocalUserException.');
        } catch (NoLocalUserException) {
            //Expected
        }

        Log::shouldHaveReceived('error')->once()->with('BaseCognitoGuard:setLocalUserData:Exception', [
            'sub' => 'b1f2c3d4-sub',
            'username' => 'b1f2c3d4-username',
        ]);
    } //Function ends
} //Class ends
