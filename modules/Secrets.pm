package Secrets;
use strict;
use warnings;
use DBI qw(:sql_types);
use Digest::SHA qw(hmac_sha256);
use Crypt::Argon2 qw(argon2id_pass);

sub new {
    my ($class, %cfg) = @_;
    # cfg: dbh, context, pepper, t_cost, m_cost_kib, parallel, key_len
    my $self = {
        dbh          => $cfg{dbh},
        CONTEXT      => $cfg{context}      // 'v1:secrets',
        PEPPER       => $cfg{pepper}       // '',
        T_COST       => $cfg{t_cost}       // 3,
        M_COST_KiB   => $cfg{m_cost_kib}   // 65536,  # 64 MiB
        PARALLEL     => $cfg{parallel}     // 1,
        KEY_LEN      => $cfg{key_len}      // 32,     # AES-256
        HAVE_URAND   => eval { require Crypt::URandom; 1 },
    };
    bless $self, $class;

    # ensure MySQL CBC
    my $mode = $self->{dbh}->selectrow_arrayref("SHOW VARIABLES LIKE 'block_encryption_mode'")->[1];
    die "MySQL block_encryption_mode is '$mode' (need aes-256-cbc)" unless $mode && $mode eq 'aes-256-cbc';

    return $self;
}

sub _random_bytes {
    my ($self, $n) = @_;
    if ($self->{HAVE_URAND}) { return Crypt::URandom::urandom($n) }
    open my $fh, '<:raw', '/dev/urandom' or die "urandom: $!";
    my $buf=''; read($fh,$buf,$n)==$n or die "urandom short read"; close $fh; return $buf;
}

sub _derive_key {
    my ($self, $password, $salt_bin) = @_;
    return argon2id_pass(
        ($password // '') . $self->{PEPPER},
        $salt_bin,
        $self->{T_COST}, $self->{M_COST_KiB}, $self->{PARALLEL}, $self->{KEY_LEN}
    );
}

# Optional: blind index (for search)
# Returns 32-byte HMAC tag over normalized plaintext with server-side pepper.
sub make_blind_index {
    my ($self, $plaintext) = @_;
    my $norm = lc $plaintext; $norm =~ s/\s+/ /g; $norm =~ s/^\s|\s$//g;
    return hmac_sha256($norm, 'blind:' . $self->{PEPPER});
}

# Insert -> returns id
sub insert_secret {
    my ($self, $password, $plaintext, %opt) = @_;
    my $dbh = $self->{dbh};

    my $kdf_salt = $self->_random_bytes(16);
    my $iv       = $self->_random_bytes(16);
    my $key      = $self->_derive_key($password, $kdf_salt);

    # encrypt via MySQL
    my $sth = $dbh->prepare("SELECT AES_ENCRYPT(?, ?, ?) AS ct");
    $sth->bind_param(1, $plaintext, SQL_BLOB);
    $sth->bind_param(2, $key,       SQL_BLOB);
    $sth->bind_param(3, $iv,        SQL_BLOB);
    $sth->execute;
    my ($ct) = $sth->fetchrow_array; $sth->finish;
    die "encrypt failed" unless defined $ct;

    my $tag = hmac_sha256($iv . $ct . $self->{CONTEXT}, $key);
    my $blind = $opt{blind_index} ? $self->make_blind_index($plaintext) : undef;

    my $sql = $blind
        ? "INSERT INTO secrets (kdf_salt, iv, ct, tag, blind_idx) VALUES (?,?,?,?,?)"
        : "INSERT INTO secrets (kdf_salt, iv, ct, tag) VALUES (?,?,?,?)";
    my $ins = $dbh->prepare($sql);
    $ins->bind_param(1, $kdf_salt, SQL_BLOB);
    $ins->bind_param(2, $iv,       SQL_BLOB);
    $ins->bind_param(3, $ct,       SQL_BLOB);
    $ins->bind_param(4, $tag,      SQL_BLOB);
    $ins->bind_param(5, $blind,    SQL_BLOB) if $blind;
    $ins->execute;
    return $dbh->{mysql_insertid};
}

# Get -> returns plaintext
sub get_secret {
    my ($self, $password, $id) = @_;
    my $dbh = $self->{dbh};
    my $row = $dbh->selectrow_hashref("SELECT kdf_salt, iv, ct, tag FROM secrets WHERE id=?", undef, $id)
        or die "not found";
    my ($salt, $iv, $ct, $tag) = @{$row}{qw/kdf_salt iv ct tag/};

    my $key = $self->_derive_key($password, $salt);
    my $chk = hmac_sha256($iv . $ct . $self->{CONTEXT}, $key);
    die "HMAC mismatch" unless $tag eq $chk;

    my $sth = $dbh->prepare("SELECT AES_DECRYPT(?, ?, ?) AS pt");
    $sth->bind_param(1, $ct,  SQL_BLOB);
    $sth->bind_param(2, $key, SQL_BLOB);
    $sth->bind_param(3, $iv,  SQL_BLOB);
    $sth->execute;
    my ($pt) = $sth->fetchrow_array; $sth->finish;
    die "decrypt failed" unless defined $pt;
    return $pt;
}

# Update plaintext in-place (re-encrypts with fresh IV, same KDF salt)
sub update_secret {
    my ($self, $password, $id, $new_plaintext) = @_;
    my $dbh = $self->{dbh};
    my $salt = $dbh->selectrow_array("SELECT kdf_salt FROM secrets WHERE id=?", undef, $id)
        or die "not found";
    my $key = $self->_derive_key($password, $salt);
    my $iv  = $self->_random_bytes(16);

    my $sth = $dbh->prepare("SELECT AES_ENCRYPT(?, ?, ?) AS ct");
    $sth->bind_param(1, $new_plaintext, SQL_BLOB);
    $sth->bind_param(2, $key,           SQL_BLOB);
    $sth->bind_param(3, $iv,            SQL_BLOB);
    $sth->execute; my ($ct) = $sth->fetchrow_array; $sth->finish;
    die "encrypt failed" unless defined $ct;

    my $tag = hmac_sha256($iv . $ct . $self->{CONTEXT}, $key);

    my $upd = $dbh->prepare("UPDATE secrets SET iv=?, ct=?, tag=? WHERE id=?");
    $upd->bind_param(1, $iv,  SQL_BLOB);
    $upd->bind_param(2, $ct,  SQL_BLOB);
    $upd->bind_param(3, $tag, SQL_BLOB);
    $upd->bind_param(4, $id);
    $upd->execute;
    return 1;
}

# Delete
sub delete_secret {
    my ($self, $id) = @_;
    my $dbh = $self->{dbh};
    $dbh->do("DELETE FROM secrets WHERE id=?", undef, $id);
    return 1;
}

# Rotate password/KDF (re-derive key, re-tag, fresh IV) for a single row
sub rotate_row_key {
    my ($self, $old_pw, $new_pw, $id) = @_;
    my $dbh = $self->{dbh};
    my $row = $dbh->selectrow_hashref("SELECT kdf_salt, iv, ct, tag FROM secrets WHERE id=?", undef, $id)
        or die "not found";
    my ($salt, $iv_old, $ct_old, $tag_old) = @{$row}{qw/kdf_salt iv ct tag/};

    # Verify first with old key
    my $old_key = $self->_derive_key($old_pw, $salt);
    my $chk = hmac_sha256($iv_old . $ct_old . $self->{CONTEXT}, $old_key);
    die "HMAC mismatch (old)" unless $tag_old eq $chk;

    # Decrypt
    my $sth = $dbh->prepare("SELECT AES_DECRYPT(?, ?, ?) AS pt");
    $sth->bind_param(1, $ct_old,  SQL_BLOB);
    $sth->bind_param(2, $old_key, SQL_BLOB);
    $sth->bind_param(3, $iv_old,  SQL_BLOB);
    $sth->execute; my ($pt) = $sth->fetchrow_array; $sth->finish;
    die "decrypt failed" unless defined $pt;

    # Re-encrypt under new key (same salt or new salt; choose new salt here)
    my $new_salt = $self->_random_bytes(16);
    my $new_key  = $self->_derive_key($new_pw, $new_salt);
    my $iv_new   = $self->_random_bytes(16);

    my $e = $dbh->prepare("SELECT AES_ENCRYPT(?, ?, ?) AS ct");
    $e->bind_param(1, $pt,     SQL_BLOB);
    $e->bind_param(2, $new_key,SQL_BLOB);
    $e->bind_param(3, $iv_new, SQL_BLOB);
    $e->execute; my ($ct_new) = $e->fetchrow_array; $e->finish;
    die "encrypt failed" unless defined $ct_new;

    my $tag_new = hmac_sha256($iv_new . $ct_new . $self->{CONTEXT}, $new_key);

    my $u = $dbh->prepare("UPDATE secrets SET kdf_salt=?, iv=?, ct=?, tag=? WHERE id=?");
    $u->bind_param(1, $new_salt, SQL_BLOB);
    $u->bind_param(2, $iv_new,   SQL_BLOB);
    $u->bind_param(3, $ct_new,   SQL_BLOB);
    $u->bind_param(4, $tag_new,  SQL_BLOB);
    $u->bind_param(5, $id);
    $u->execute;
    return 1;
}

1;


