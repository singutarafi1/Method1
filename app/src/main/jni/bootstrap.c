#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define BLKROSET    0x125d
#define SOCK_PATH   "/dev/.sm_root_sock"
#define CMD_STOP    0xFFFFFFFFU

static void touch(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY, 0666);
    if (fd >= 0)
        close(fd);
}

static int should_ro(const char *name)
{
    size_t len = strlen(name);
    if (!strcmp(name, "super"))  return 1;
    if (!strcmp(name, "misc"))   return 1;
    if (!strcmp(name, "steady")) return 1;
    if (len >= 2 && name[len - 2] == '_' &&
        (name[len - 1] == 'a' || name[len - 1] == 'b'))
        return 1;
    return 0;
}

static void set_partitions_ro(void)
{
    DIR *dir = opendir("/dev/block/by-name");
    if (!dir)
        return;

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (!should_ro(ent->d_name))
            continue;

        char path[128];
        snprintf(path, sizeof(path), "/dev/block/by-name/%s", ent->d_name);

        int fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;

        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
            int on = 1;
            ioctl(fd, BLKROSET, &on);
        }
        close(fd);
    }
    closedir(dir);
}

static ssize_t read_full(int fd, void *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, (char *)buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    return (ssize_t)off;
}

static ssize_t write_full(int fd, const void *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, (const char *)buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return (ssize_t)off;
}

static int run_server(void)
{
    touch("/dev/dfm1");
    set_partitions_ro();
    touch("/dev/dfm3");

    pid_t pid = fork();
    if (pid < 0) {
        touch("/dev/dfme0");
        return 1;
    }
    if (pid > 0)
        return 0;

    setsid();
    chdir("/");
    signal(SIGCHLD, SIG_DFL);
    signal(SIGPIPE, SIG_IGN);

    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, 0);
        dup2(devnull, 1);
        dup2(devnull, 2);
        if (devnull > 2) close(devnull);
    }

    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) {
        touch("/dev/dfme1");
        _exit(1);
    }

    unlink(SOCK_PATH);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path) - 1);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        touch("/dev/dfme1");
        _exit(1);
    }
    chmod(SOCK_PATH, 0666);

    if (listen(srv, 16) < 0) {
        touch("/dev/dfme1");
        _exit(1);
    }

    /* Signal exp.c that root daemon is live so exp.c restores libc++.so immediately */
    touch("/dev/dfm6");

    for (;;) {
        int conn = accept(srv, NULL, NULL);
        if (conn < 0) {
            if (errno == EINTR) continue;
            break;
        }

        uint32_t cmd_len = 0;
        struct iovec iov = { .iov_base = &cmd_len, .iov_len = sizeof(cmd_len) };
        char cmsg_buf[CMSG_SPACE(sizeof(int) * 3)];
        memset(cmsg_buf, 0, sizeof(cmsg_buf));

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf;
        msg.msg_controllen = sizeof(cmsg_buf);

        ssize_t rn = recvmsg(conn, &msg, 0);
        if (rn != sizeof(cmd_len)) {
            close(conn);
            continue;
        }

        int fds[3] = { -1, -1, -1 };
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(int) * 3)) {
                memcpy(fds, CMSG_DATA(cm), sizeof(int) * 3);
            }
        }

        if (cmd_len == CMD_STOP) {
            for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
            int32_t ok = 0;
            write_full(conn, &ok, sizeof(ok));
            close(conn);
            unlink(SOCK_PATH);
            break;
        }

        if (fds[0] < 0 || fds[1] < 0 || fds[2] < 0 || cmd_len > 65536) {
            for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
            close(conn);
            continue;
        }

        char *cmd = NULL;
        if (cmd_len > 0) {
            cmd = malloc(cmd_len + 1);
            if (!cmd || read_full(conn, cmd, cmd_len) != (ssize_t)cmd_len) {
                free(cmd);
                for (int i = 0; i < 3; i++) close(fds[i]);
                close(conn);
                continue;
            }
            cmd[cmd_len] = '\0';
        }

        pid_t cpid = fork();
        if (cpid == 0) {
            dup2(fds[0], 0);
            dup2(fds[1], 1);
            dup2(fds[2], 2);
            for (int i = 0; i < 3; i++) {
                if (fds[i] > 2) close(fds[i]);
            }
            close(conn);
            close(srv);

            setenv("PATH", "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin", 1);
            if (cmd)
                execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
            else
                execl("/system/bin/sh", "sh", (char *)NULL);
            _exit(127);
        }

        for (int i = 0; i < 3; i++) close(fds[i]);
        free(cmd);

        int32_t exit_code = 1;
        if (cpid > 0) {
            int status = 0;
            if (waitpid(cpid, &status, 0) > 0) {
                exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : (128 + WTERMSIG(status));
            }
        }
        write_full(conn, &exit_code, sizeof(exit_code));
        close(conn);
    }

    close(srv);
    _exit(0);
}

static int run_client(int argc, char **argv)
{
    uint32_t cmd_len = 0;
    const char *cmd = NULL;

    if (argc >= 2 && !strcmp(argv[1], "--stop")) {
        cmd_len = CMD_STOP;
    } else if (argc >= 3 && !strcmp(argv[1], "-c")) {
        cmd = argv[2];
        cmd_len = (uint32_t)strlen(cmd);
    } else if (argc >= 2) {
        cmd = argv[1];
        cmd_len = (uint32_t)strlen(cmd);
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "temp-root daemon not active (%s)\n", strerror(errno));
        close(fd);
        return 1;
    }

    struct iovec iov = { .iov_base = &cmd_len, .iov_len = sizeof(cmd_len) };
    char cmsg_buf[CMSG_SPACE(sizeof(int) * 3)];
    memset(cmsg_buf, 0, sizeof(cmsg_buf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);

    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int) * 3);
    int fds[3] = { 0, 1, 2 };
    memcpy(CMSG_DATA(cm), fds, sizeof(fds));

    if (sendmsg(fd, &msg, 0) < 0) {
        perror("sendmsg");
        close(fd);
        return 1;
    }

    if (cmd && cmd_len > 0 && cmd_len != CMD_STOP) {
        if (write_full(fd, cmd, cmd_len) != (ssize_t)cmd_len) {
            perror("write cmd");
            close(fd);
            return 1;
        }
    }

    int32_t exit_code = 1;
    if (read_full(fd, &exit_code, sizeof(exit_code)) != sizeof(exit_code)) {
        close(fd);
        return 1;
    }

    close(fd);
    return (int)exit_code;
}

int main(int argc, char **argv)
{
    if (getuid() == 0 && argc == 1)
        return run_server();
    return run_client(argc, argv);
}
