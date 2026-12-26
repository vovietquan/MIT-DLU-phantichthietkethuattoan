# Nguồn số liệu tham chiếu

Lần đo đầy đủ chạy từ `src/bench.py` trên Windows. Các tệp `environment_E*.json` và `environment.json` lưu mã SHA-256 tại thời điểm chạy. Mã của `bench.py` khi đo được lưu nguyên văn tại `bench_measured.py.txt`. Trong bản phát hành chỉ có mô tả hàm E10 và hai dòng chú thích E11 được sửa để gọi đúng tên kiểm định ghép cặp và bộ thử CSIC. Cây cú pháp sau khi loại mô tả hàm trùng nhau. Các mô-đun đo còn lại trong `src` khớp các mã đã lưu.

Lần chạy chính thực hiện lần lượt các kịch bản đầy đủ, với tác vụ kiểm thử rút gọn khác cùng chạy trên máy từ cuối E05. Các lượt sau E05 có thể chịu ảnh hưởng của tải hệ thống. Tệp `raw_timings.csv` có 1.514 lượt đo riêng lẻ. Kết quả rút gọn không được ghép vào số liệu tham chiếu. E06 và E07 là các đối chiếu trên những lần đo đã có.

Lệnh `python reproduce.py` từ thư mục ma-nguon đo lại trong thư mục mới. Mốc thời gian, mã tệp bench.py sau khi chỉnh chú thích và thời gian chạy sẽ khác lần đo tham chiếu.
