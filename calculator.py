
from decimal import Decimal, InvalidOperation


def get_number(message):
    """Read and validate a decimal number."""
    while True:
        value = input(message).strip().replace(",", ".")

        try:
            number = Decimal(value)

            if not number.is_finite():
                raise ValueError

            return number

        except (InvalidOperation, ValueError):
            print("Invalid number. Please try again.")


def format_result(number):
    """Remove unnecessary trailing decimal zeros."""
    if number == 0:
        return "0"

    result = format(number, "f")

    if "." in result:
        result = result.rstrip("0").rstrip(".")

    return result


def calculate(first, second, operation):
    if operation == "1":
        return first + second

    elif operation == "2":
        return first - second

    elif operation == "3":
        return first * second

    elif operation == "4":
        if second == 0:
            raise ZeroDivisionError

        return first / second


def main():
    print("===== DECIMAL CALCULATOR =====")

    while True:
        print("\nChoose an operation:")
        print("1. Addition (+)")
        print("2. Subtraction (-)")
        print("3. Multiplication (*)")
        print("4. Division (/)")
        print("5. Exit")

        choice = input("Your choice: ").strip()

        if choice == "5":
            print("Calculator closed.")
            break

        if choice not in ("1", "2", "3", "4"):
            print("Invalid choice. Try again.")
            continue

        first = get_number("Enter the first number: ")
        second = get_number("Enter the second number: ")

        try:
            result = calculate(first, second, choice)
            print("Result:", format_result(result))

        except ZeroDivisionError:
            print("Error: Division by zero is not allowed.")


if __name__ == "__main__":
    main()
