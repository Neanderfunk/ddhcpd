#include <errno.h>
#include <net/if.h>
#include <string.h>
#include <sys/socket.h>
#include <netlink/msg.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>
#include <linux/rtnetlink.h>

#include "epoll.h"
#include "logger.h"
#include "tools.h"
#include "types.h"

static int callback(struct nl_msg *msg, void* vcfg) {
  ddhcp_config *config = (ddhcp_config*) vcfg;
  struct nlmsghdr* hdr = nlmsg_hdr(msg);

  DEBUG("netlink_callback(...): callback triggered\n");

  if (hdr->nlmsg_type == RTM_NEWLINK) {
    struct ifinfomsg* data = NLMSG_DATA(hdr);
    if (DDHCP_SKT_SERVER(config)->interface_id == data->ifi_index) {
      DEBUG("netlink_callback(...): action on server interface\n");
    }
    if (data->ifi_flags & IFF_UP) {
      DEBUG("netlink_callback(...): iface(%i) up\n",data->ifi_index);
    } else {
      DEBUG("netlink_callback(...): iface(%i) down\n",data->ifi_index);
    }
  } 

  if (hdr->nlmsg_type == RTM_DELLINK) {
    struct ifinfomsg* data = NLMSG_DATA(hdr);
    DEBUG("netlink_callback(...): iface(%i) deleted\n",data->ifi_index);
  }

  return 0;
}

ATTR_NONNULL_ALL int netlink_in(epoll_data_t data,ddhcp_config* config) {
  UNUSED(config);
  ddhcp_epoll_data* ptr = (ddhcp_epoll_data*) data.ptr;
  // The socket is edge triggered: read until it is empty. One read per
  // event left messages behind until the receive buffer overflowed.
  for (int i = 0; i < 1000; i++) {
    char c;
    ssize_t len = recv(ptr->fd, &c, sizeof(c), MSG_PEEK | MSG_DONTWAIT);
    if (len < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == ENOBUFS) {
        WARNING("netlink_in(...): receive buffer overflowed, link events lost\n");
        continue;
      }
      if (errno != EAGAIN) {
        WARNING("netlink_in(...): recv: %s\n", strerror(errno));
      }
      break;
    }
    nl_recvmsgs_default((struct nl_sock*) ptr->data);
  }
  return 0;
}

ATTR_NONNULL_ALL int netlink_init(epoll_data_t data,ddhcp_config* config) {
  ddhcp_epoll_data* ptr = (ddhcp_epoll_data*) data.ptr;
  DEBUG("netlink_init(config)\n");
  struct nl_sock *sock;

  sock = nl_socket_alloc();

  if (sock == NULL) {
    FATAL("netlink_init(...): Unable to open netlink socket\n");
    return -1;
  }

  nl_socket_disable_seq_check(sock);
  nl_socket_set_nonblocking(sock);
  nl_socket_modify_cb(sock,NL_CB_VALID,NL_CB_CUSTOM,callback,(void*) config);

  if (nl_connect(sock, NETLINK_ROUTE) < 0) {
    FATAL("netlink_init(...): Unable to connect to netlink route module");
    return -1;
  } else {
    ptr->fd = nl_socket_get_fd(sock);
    ptr->data = (void*) sock;
  }

  nl_socket_add_memberships(sock, RTNLGRP_LINK, 0);

  return 0;
}

ATTR_NONNULL_ALL int netlink_close(epoll_data_t data, ddhcp_config* config) {
  UNUSED(config);
  ddhcp_epoll_data* ptr = (ddhcp_epoll_data*) data.ptr;
  nl_socket_free((struct nl_sock*) ptr->data);
  return 0;
}
