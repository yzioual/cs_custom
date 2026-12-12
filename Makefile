NAME := ft_nmap
CC := cc
CFLAGS := -Wall -Wextra -Werror -g -Iinclude
LDLIBS := -lpcap -lpthread
SRCS := src/main.c \
        src/parser/parser.c \
        src/parser/ports.c \
        src/visual/display.c \
        src/parser/scans.c \
        src/network/parse.c \
        src/network/classify.c \
        src/network/utils.c \
        src/network/packet.c
OBJS := $(SRCS:.c=.o)

all: $(NAME)
$(NAME): $(OBJS)
	$(CC) $(OBJS) $(LDLIBS) -o $(NAME)
$(OBJS): include/ft_nmap.h
clean:
	rm -f $(OBJS)
fclean: clean
	rm -f $(NAME) test_classify test_checksum test_packet
re: fclean all

# unit tests: no network, no root
test:
	$(CC) $(CFLAGS) tests/test_classify.c src/network/classify.c src/parser/scans.c -o test_classify
	./test_classify
	$(CC) $(CFLAGS) tests/test_checksum.c src/network/utils.c -o test_checksum
	./test_checksum
	$(CC) $(CFLAGS) tests/test_packet.c src/network/packet.c src/network/utils.c src/parser/scans.c -o test_packet
	./test_packet
.PHONY: all clean fclean re test
