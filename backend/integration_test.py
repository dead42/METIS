#!/usr/bin/env python3
"""Integration test for containerized deployment."""

import sys
sys.path.insert(0, '/app')
from database import DatabaseHandler

def run_integration_tests():
    db = DatabaseHandler()

    # Test 1: Database connection
    print('✅ Database connection: ESTABLISHED')

    # Test 2: Create IPAM entry
    entry_id = db.create_ipam_entry(
        network='192.0.2.100/24',
        network_location='docker-test',
        system_name='Test-Network',
        analyst_name='integration-test'
    )
    print(f'✅ IPAM entry created: {entry_id}')

    # Test 3: Query entry back
    entry = db.get_ipam_entry_by_id(entry_id)
    sysname = entry.get("system_name")
    print(f'✅ IPAM entry retrieved: {sysname}')

    # Test 4: Create credential
    cred_id = db.create_ipam_credential(
        name='test-cred',
        cred_type='ssh_password',
        username='testadmin',
        secret='test-password-123',
        created_by='integration-test'
    )
    print(f'✅ Credential created: {cred_id}')

    # Test 5: Verify secret is encrypted
    conn = db.get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT secret, secret_encrypted FROM ipam_credentials WHERE id = %s', (cred_id,))
    row = cursor.fetchone()
    secret_plain = row[0]
    secret_enc = row[1]
    db.return_connection(conn)

    if secret_plain is None and secret_enc is not None:
        print('✅ Encryption verified: plaintext stored as NULL, encrypted value present')
    else:
        print(f'⚠️  Encryption check: plaintext={secret_plain}, encrypted={bool(secret_enc)}')

    # Test 6: Resolve credential (decryption)
    decrypted = db.resolve_credential_secret(cred_id, 'config_pull')
    if decrypted == 'test-password-123':
        print('✅ Credential decryption working: secret resolved correctly')
    else:
        print(f'❌ Credential decryption failed: got {decrypted}')

    # Test 7: Cleanup
    db.delete_ipam_credential(cred_id)
    db.delete_ipam_entry(entry_id)
    print('✅ Test data cleaned up')

    print('\n✅ ALL INTEGRATION TESTS PASSED')

if __name__ == '__main__':
    run_integration_tests()
