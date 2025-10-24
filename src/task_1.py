import mmh3
from tabulate import tabulate


class BloomFilter:
    """Фільтр Блума для перевірки унікальності паролів."""
    def __init__(self, size: int, num_hashes: int):
        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = [0] * size

    def add(self, item: str):
        for i in range(self.num_hashes):
            index = mmh3.hash(item, i) % self.size
            self.bit_array[index] = 1

    def contains(self, item: str) -> bool:
        for i in range(self.num_hashes):
            index = mmh3.hash(item, i) % self.size
            if self.bit_array[index] == 0:
                return False
        return True


def is_correct_password_format(password: str) -> bool:
    """
    Перевіряє, чи є пароль коректним.

    Args:
        password (str): Пароль для перевірки.

    Returns:
        bool: True, якщо пароль є коректним, False в іншому випадку.
    """
    return isinstance(password, str) and len(password) > 0


def check_password_uniqueness(bloom_filter: BloomFilter, passwords: list[str]) -> dict[str, int]:
    """
    Перевіряє унікальність паролів за допомогою фільтра Блума.

    Args:
        bloom_filter (BloomFilter): Екземпляр фільтра Блума.
        passwords (list[str]): Список паролів для перевірки.
    Returns:
        dict[str, int]: Словник з паролями та їх статусами.
    """
    results = {}
    for password in passwords:
        if not is_correct_password_format(password):
            results[str(password)] = 2
            continue
        password = str(password)
        if bloom_filter.contains(password):
            results[password] = 1
        else:
            results[password] = 0
            bloom_filter.add(password)

    return results


def test():
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    wrong_format_passwords = [12345, None, "", [], {}]
    results.update(check_password_uniqueness(bloom, wrong_format_passwords))

    statuses = {
        0: "унікальний",
        1: "вже використаний",
        2: 'невірний формат пароля',
    }

    # Виведення результатів
    table_data = [(f"'{password}'", statuses[status]) for password, status in results.items()]
    print(tabulate(table_data, headers=["Пароль", "Статус"], tablefmt="pipe"))


if __name__ == "__main__":
    test()
