NAME := ft_nmap
CC := cc
CFLAGS := -Wall -Wextra -Werror -g -Iinclude
LDLIBS := -lpcap -lpthread
OBJ_DIR := build
SRC_DIR := src
SRCS := $(shell find $(SRC_DIR) -name '*.c')
OBJS := $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(SRCS))

all: $(NAME)
$(NAME): $(OBJS)
	$(CC) $(OBJS) $(LDLIBS) -o $(NAME)
$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c include/ft_nmap.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@
clean:
	rm -rf $(OBJ_DIR)
fclean: clean
	rm -f $(NAME)
re: fclean all

.PHONY: all clean fclean re
