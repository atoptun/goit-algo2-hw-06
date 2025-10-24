import json
import timeit
from pathlib import Path
from typing import Generator, Iterable
from datasketch import HyperLogLog, HyperLogLogPlusPlus
from tabulate import tabulate
from collections import Counter


def load_ip_list(file_path: Path) -> list[str]:
    """
    Returns list of IP addresses from a JSON file.
    
    Args:
        file_path (Path): Path to the JSON file.
    Returns:
        list[str]: List of IP addresses as strings.
    """
    data_str = []
    try:
        with open(file_path, 'r', encoding='utf-8') as file:
            for line in file:
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict) and (ip := obj.get('remote_addr')):
                        if isinstance(ip, str) and len(ip) > 0:
                            data_str.append(ip)
                except json.JSONDecodeError:
                    continue
    except IOError as e:
        print(f'Read file error: {e}')
    return data_str


def get_ips(file_path: Path) -> Generator[str, None, None]:
    """
    Returns a generator of IP addresses from a JSON file.

    Args:
        file_path (Path): Path to the JSON file.
    Yields:
        str: IP address.
    """
    try: 
        with open(file_path, 'r', encoding='utf-8') as file:
            for line in file:
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict) and (ip := obj.get('remote_addr')):
                        if isinstance(ip, str) and len(ip) > 0:
                            yield ip
                except json.JSONDecodeError:
                    continue
    except IOError as e:
        print(f'Read file error: {e}')


def test_set(data: Iterable[str]) -> int:
    """
    Tests counting unique IP addresses using a set.

    Args:
        data (Iterable[str]): Iterable of IP addresses as strings.
    Returns:
        int: Number of unique IP addresses.
    """
    unique_ips = set(data)
    return len(unique_ips)


def test_counter(data: Iterable[str]) -> int:
    """
    Tests counting unique IP addresses using a counter.

    Args:
        data (Iterable[str]): Iterable of IP addresses as strings.
    Returns:
        int: Number of unique IP addresses.
    """
    counter = Counter(data)
    return len(counter)


def test_hll(data: Iterable[str]) -> float:
    """
    Tests counting unique IP addresses using HyperLogLog.
    Args:
        data (Iterable[str]): Iterable of IP addresses as strings.
    Returns:
        float: Estimated number of unique IP addresses.
    """
    hll = HyperLogLog(p=8)
    for ip in data:
        hll.update(ip.encode('utf-8'))
    return hll.count()


def test():
    file_path = Path('data/lms-stage-access.log')
    if not file_path.exists():
        print(f'File not found: {file_path}')
        return

    data_str = load_ip_list(file_path)

    report_data = []
    num_tests = 100

    elapsed_time_list = timeit.timeit(lambda: test_set(data_str), number=num_tests)
    elapsed_time_gen = timeit.timeit(lambda: test_set(get_ips(file_path)), number=num_tests)
    estimated_unique_ips = test_set(data_str)
    report_data.append(['Set', estimated_unique_ips, elapsed_time_list, elapsed_time_gen])

    elapsed_time_list = timeit.timeit(lambda: test_counter(data_str), number=num_tests)
    elapsed_time_gen = timeit.timeit(lambda: test_counter(get_ips(file_path)), number=num_tests)
    estimated_unique_ips = test_counter(data_str)
    report_data.append(['Counter', estimated_unique_ips, elapsed_time_list, elapsed_time_gen])

    elapsed_time_list = timeit.timeit(lambda: test_hll(data_str), number=num_tests)
    elapsed_time_gen = timeit.timeit(lambda: test_hll(get_ips(file_path)), number=num_tests)
    estimated_unique_ips = test_hll(data_str)
    report_data.append(['HyperLogLog (str)', estimated_unique_ips, elapsed_time_list, elapsed_time_gen])

    print()
    print(f'File: {file_path}')
    print(f'Size: {file_path.stat().st_size} bytes')
    print(f'Number of records: {len(data_str)}')
    print(f'Number of tests: {num_tests}')
    header = ['Method', 'Unique IPs', f'Time, list', f'Time, generator']
    print(tabulate(report_data, headers=header, floatfmt='0.4f', tablefmt='pipe'))
    print()


if __name__ == '__main__':
    test()
