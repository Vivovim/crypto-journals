#!/usr/bin/env perl
use strict;
use warnings;
use DBI;
use lib '/home/ctopher/bin/modules/'; # Place the modules directory Here!!!!
use Secrets;
use Term::ReadKey;

# DB conf
my $dsn  = "DBI:mysql:database=secure;host=localhost;mysql_enable_utf8mb4=1";
my $user = "__DB-USER__";
my $pass = "__DB-PASSWD__";

my $dbh = DBI->connect($dsn, $user, $pass, { RaiseError => 1, AutoCommit => 1 });

my $sec = Secrets->new(
    dbh        => $dbh,
    context    => 'v1:secrets',
    pepper     => $ENV{APP_PEPPER} // '',
    t_cost     => 3,
    m_cost_kib => 65536,
    parallel   => 1,
    key_len    => 32,
);




my %options = (
	1 => 'encrypt',
	2 => 'decrypt',
	3 => 'change password',
	4 => 'Setup'
);


print "What do you want: \n";

my @group = sort { $a <=> $b } keys %options;

foreach my $key (@group) {
	print "$key\t$options{$key}\n";
}


my $answer = <STDIN>;

chomp($answer);


print "$options{$answer}\n";











sub passkey {

print "Enter your password: ";
	ReadMode('noecho');
	my $secure = ReadLine(0);
	chomp($secure);
	ReadMode('restore');

	my $sec = &TestPassword($secure);

	if ($sec == 1) {

	return($secure);

	} else {

	&passkey();


	}

}




















if ($answer == 1) {

my $secure = &passkey();

my $now = time;

my $file = "/tmp/secure-journal.txt";
my $line;

 system("vim $file");
    open( FI, $file ) || die "sorry dave couldn't do that $file $!";

    while (<FI>) {
        $line .= $_;
    }


system("rm $file");



my $id = $sec->insert_secret($secure, $line, blind_index => 1);
print "ID = $id\n";
my $here = time;

my $timex = $here - $now;

print "$timex\n";

} elsif ($answer == 2) {


my $secure1 = &passkey();

# print "Enter the ID For the record\n";
# my $recid1 = <STDIN>;
# chomp($recid1);

open(my $fh2, '|-', 'more') or die "Can't open pipe to more: $!";

my $head	= "000000000000000000000010000000000000000000000000000000000000000042bitpi\n";
my $foot	= "000000000000000000000011111111111111111111111111111111111111111142bitpi\n";




	my $sth = $dbh->prepare( "SELECT id from secrets ORDER By id ASC"); 
		$sth->execute();





		while (my @row = $sth->fetchrow_array()) {
			my $id = $row[0];

	print $fh2 "$head\n";

    my $pt = $sec->get_secret($secure1, $id);
    print $fh2 "$pt\n";

	print $fh2 "$foot\n";

	}

	close($fh2);

}


# =========== End if statement ==========

if ($answer == 3) {

print "Enter your old passkey: \n";

my $secure1 = &passkey();


print "Enter your new passkey: \n";
my $new_pw = <STDIN>;

chomp($new_pw);









	my $sth = $dbh->prepare( "SELECT id from secrets ORDER By id ASC"); 
		$sth->execute();





		while (my @row = $sth->fetchrow_array()) {

		my $id = $row[0];

    $sec->rotate_row_key($secure1, $new_pw, $id);
    print "rotated id=$id\n";

}

	print "Password Updated\n";

}


if ($answer == 4) {

print "Enter your new passkey: \n";
my $new_pw = <STDIN>;

chomp($new_pw);

my $setupline = "Success!!\n";

my $id = $sec->insert_secret($new_pw, $setupline, blind_index => 1);
print "ID = $id\n";
print "ALL READY TO GO. . . Goodbye. . .\n";

exit(0);


}










sub TestPassword {

	my $pass = shift;
	my $rec = 1;
	my $pt = "";

my $ok = eval {

    $pt = $sec->get_secret($pass, $rec);
 1;
};



	if ($pt eq "Success!!\n") {

		print "Access granted\n";
		return(1);

	} else {


	print "Access Denied\n";
	&passkey();
	# return(0);

	}



#    print "$pt\n";




}












# print "Enter your plain text: ";
# my $plain = <STDIN>;
# chomp($plain);
# print "Enter your password: ";
# my $pass = <STDIN>;
# chomp($pass);
# my $id = $sec->insert_secret($pass, $plain, blind_index => 1);
# print "ID = $id\n";



# my $cmd;
#my $cmd = shift @ARGV // usage();
#
#if ($cmd eq 'put') {
#    my ($password, $plaintext) = @ARGV; usage() unless defined $plaintext;
#    my $id = $sec->insert_secret($password, $plaintext, blind_index => 1);
#    print "id=$id\n";
#}
#elsif ($cmd eq 'get') {
#    my ($password, $id) = @ARGV; usage() unless defined $id;
#    my $pt = $sec->get_secret($password, $id);
#    print "$pt\n";
#}
#elsif ($cmd eq 'update') {
#    my ($password, $id, $new_pt) = @ARGV; usage() unless defined $new_pt;
#    $sec->update_secret($password, $id, $new_pt);
#    print "updated id=$id\n";
#}
#elsif ($cmd eq 'del') {
#    my ($id) = @ARGV; usage() unless defined $id;
#    $sec->delete_secret($id);
#    print "deleted id=$id\n";
#}
#elsif ($cmd eq 'rotate') {
#    my ($old_pw, $new_pw, $id) = @ARGV; usage() unless defined $id;
#    $sec->rotate_row_key($old_pw, $new_pw, $id);
#    print "rotated id=$id\n";
#}
#elsif ($cmd eq 'find') {
#    # demo blind-index lookup (exact match)
#    my ($password, $needle) = @ARGV; usage() unless defined $needle;
#    my $idx = $sec->make_blind_index($needle);
#    my $ids = $dbh->selectcol_arrayref("SELECT id FROM secrets WHERE blind_idx=?", undef, $idx);
#    print @$ids ? join("\n", @$ids)."\n" : "no match\n";
#}
#else { usage() }

sub usage {
    print <<"USAGE";
Usage:
  secrets.pl put <password> <plaintext>
  secrets.pl get <password> <id>
  secrets.pl update <password> <id> <new_plaintext>
  secrets.pl del <id>
  secrets.pl rotate <old_password> <new_password> <id>
  secrets.pl find <password> <plaintext>   # equality lookup via blind index
USAGE
    exit 1;
}


