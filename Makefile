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
        src/network/packet.c \
        src/network/capture.c \
        src/network/match.c
OBJS := $(SRCS:.c=.o)

all: $(NAME)
$(NAME): $(OBJS)
	$(CC) $(OBJS) $(LDLIBS) -o $(NAME)
$(OBJS): include/ft_nmap.h
clean:
	rm -f $(OBJS)
fclean: clean
	rm -f $(NAME)
re: fclean all

.PHONY: all clean fclean re
