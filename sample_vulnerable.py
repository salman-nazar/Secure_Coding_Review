def login():
    password = "admin123"

    username = input("Username: ")
    command = input("Command: ")

    eval(command)

    return username


def execute():
    code = input("Enter code: ")
    exec(code)