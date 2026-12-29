/*
 * Copyright (c) 2002-2021, City of Paris
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  1. Redistributions of source code must retain the above copyright notice
 *     and the following disclaimer.
 *
 *  2. Redistributions in binary form must reproduce the above copyright notice
 *     and the following disclaimer in the documentation and/or other materials
 *     provided with the distribution.
 *
 *  3. Neither the name of 'Mairie de Paris' nor 'Lutece' nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * License 1.0
 */
package fr.paris.lutece.util.signrequest;

import java.security.Key;
import java.security.KeyPair;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import jakarta.servlet.http.HttpServletRequest;

import fr.paris.lutece.util.jwt.service.JWTUtil;

public abstract class AbstractJWTRSAAuthenticator extends AbstractJWTAuthenticator
{
    private final AtomicBoolean _bKeyError = new AtomicBoolean( );
    private String _strEncryptionAlgorythmName;
    private final String DEFAULT_ENC_ALGO_NAME = "RS256";

    /**
     * Constructor
     * 
     * @param mapClaimsToCheck
     *            The map of claims key/values to check in the JWT
     * @param strJWTHttpHeader
     *            The name of the header which contains the JWT
     * @param lValidityPeriod
     *            The validity period
     * @param strEncryptionAlgorythmName
     *            The name of the algorithm.
     */
    public AbstractJWTRSAAuthenticator( Map<String, String> mapClaimsToCheck, String strJWTHttpHeader, long lValidityPeriod, String strEncryptionAlgorythmName )
    {
        super( mapClaimsToCheck, strJWTHttpHeader, lValidityPeriod );
        _strEncryptionAlgorythmName = strEncryptionAlgorythmName;

        if ( _strEncryptionAlgorythmName == null )
        {
            _strEncryptionAlgorythmName = DEFAULT_ENC_ALGO_NAME;
        }
    }

    /**
     * {@inheritDoc }
     */
    @Override
    public boolean isRequestAuthenticated( HttpServletRequest request )
    {
        KeyPair keyPair = getKeyPair( );
        if ( keyPair == null || keyPair.getPublic( ) == null )
        {
            // without the key no request can be trusted; written once, here when no key is configured
            logKeyError( "no public key can be read", new IllegalStateException( "no public key" ) );
            return false;
        }
        Key key = keyPair.getPublic( );
        boolean validSignature = JWTUtil.checkSignature( request, _strJWTHttpHeader, key );

        if ( validSignature )
        {
            return super.isRequestAuthenticated( request, key );
        }
        return false;
    }

    /**
     * {@inheritDoc }
     */
    @Override
    public AuthenticateRequestInformations getSecurityInformations(  List<String> elements )
    {
        KeyPair keyPair = getKeyPair( );
        if ( keyPair == null || keyPair.getPrivate( ) == null )
        {
            throw new IllegalStateException( "The request cannot be signed: no private key can be read" );
        }

        return new AuthenticateRequestInformations( ).addSecurityHeader( _strJWTHttpHeader,
                JWTUtil.buildBase64JWT( _mapClaimsToCheck, getExpirationDate( ), _strEncryptionAlgorythmName, keyPair.getPrivate( ) ) );
 
    }

    /**
     * Get the RSA public/private key pair
     * 
     * @return the RSA public/private key pair
     */
    protected abstract KeyPair getKeyPair( );

    /**
     * Logs that the key cannot be read. It is read for each request: the error is written once, until the key is read again.
     *
     * @param strError
     *            what cannot be read
     * @param e
     *            the cause
     */
    protected void logKeyError( String strError, Exception e )
    {
        if ( _bKeyError.compareAndSet( false, true ) )
        {
            LOGGER.error( "SignRequest - {}: every request is refused, the next errors are written at debug", strError, e );
        }
        else
        {
            LOGGER.debug( "SignRequest - {}: {}", strError, e.getClass( ).getName( ) );
        }
    }

    /**
     * Tells that the key was read: a next error is written again
     */
    protected void keyRead( )
    {
        _bKeyError.set( false );
    }

}
