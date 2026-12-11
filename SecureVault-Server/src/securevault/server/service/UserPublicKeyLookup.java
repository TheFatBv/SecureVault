package securevault.server.service;

import java.sql.SQLException;
import java.util.Optional;
import securevault.common.net.OrderProtocol;
import securevault.server.db.UserRepository;
import securevault.server.db.UserRepository.UserAuthRecord;

/**
 * Lookup contract to retrieve an active user's registered RSA-2048 public key (Base64 X.509)
 * for Non-Repudiation digital signature verification.
 */
public interface UserPublicKeyLookup {

    Optional<UserKeyInfo> findActiveUserKey(int userId) throws OrderSecurityException;

    static UserPublicKeyLookup fromUserRepository(final UserRepository userRepository) {
        return new UserPublicKeyLookup() {
            @Override
            public Optional<UserKeyInfo> findActiveUserKey(int userId) throws OrderSecurityException {
                try {
                    Optional<UserAuthRecord> recordOpt = userRepository.findById(userId);
                    if (!recordOpt.isPresent()) {
                        return Optional.empty();
                    }
                    UserAuthRecord record = recordOpt.get();
                    if (!record.isActive()) {
                        return Optional.empty();
                    }
                    return Optional.of(new UserKeyInfo(
                            record.getUserId(),
                            record.getUsername().value(),
                            record.getRole().value(),
                            record.getRsaPublicKeyBase64()
                    ));
                } catch (SQLException ex) {
                    throw new OrderSecurityException(
                            OrderProtocol.CODE_INTERNAL_ERROR,
                            "Failed to query user public key.",
                            ex
                    );
                }
            }
        };
    }

    final class UserKeyInfo {

        private final int userId;
        private final String username;
        private final String role;
        private final String rsaPublicKeyBase64;

        public UserKeyInfo(int userId, String username, String role, String rsaPublicKeyBase64) {
            this.userId = userId;
            this.username = username;
            this.role = role;
            this.rsaPublicKeyBase64 = rsaPublicKeyBase64;
        }

        public int getUserId() {
            return userId;
        }

        public String getUsername() {
            return username;
        }

        public String getRole() {
            return role;
        }

        public String getRsaPublicKeyBase64() {
            return rsaPublicKeyBase64;
        }
    }
}
