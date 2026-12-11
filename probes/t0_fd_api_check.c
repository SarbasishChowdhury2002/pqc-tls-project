#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>

static int (*volatile ssl_get_fd_ref)(const SSL *) = SSL_get_fd;
static int (*volatile getsockopt_ref)(
    int, int, int, void *, socklen_t *) = getsockopt;

int main(void)
{
    (void)ssl_get_fd_ref;
    (void)getsockopt_ref;
    return 0;
}
