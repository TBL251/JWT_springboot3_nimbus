$(document).ready(function () {
    function showFeedback(message, type) {
        var box = $('#feedback');
        if (!box.length) {
            alert(message);
            return;
        }
        box.removeClass('d-none alert-success alert-danger alert-info')
            .addClass('alert-' + (type || 'info'))
            .text(message);
    }

    function loadProfile() {
        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            success: function (data) {
                $('#profile').text(data.fullName || '');
                $('#profileEmail').text(data.email || '');
                $('#avatarContainer').empty();
                if (data.images) {
                    $('<img>', {
                        id: 'images',
                        src: data.images,
                        alt: data.fullName || 'User avatar',
                        width: 80,
                        class: 'rounded'
                    }).appendTo('#avatarContainer');
                }
                loadTokens();
            },
            error: function (xhr) {
                showFeedback('Phiên đăng nhập đã hết hạn hoặc token bị thu hồi (' + xhr.status + '). Vui lòng đăng nhập lại.', 'danger');
            }
        });
    }

    function loadTokens() {
        $.ajax({
            type: 'GET',
            url: '/auth/tokens',
            dataType: 'json',
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            success: function (tokens) {
                var tbody = $('#tokensTableBody');
                tbody.empty();
                if (!tokens || !tokens.length) {
                    tbody.append('<tr><td colspan="5" class="text-muted text-center">Chưa có token</td></tr>');
                    return;
                }
                tokens.forEach(function (t) {
                    var isRevoked = t.revoked || t.expired;
                    var statusText = isRevoked ? 'ĐÃ THU HỒI' : 'ĐANG HOẠT ĐỘNG';
                    var badge = isRevoked ? 'bg-secondary' : 'bg-success';
                    var row = $('<tr>');
                    row.append($('<td>').text(t.id));
                    row.append($('<td>').text(t.tokenType));
                    row.append($('<td>').text(t.jti ? t.jti.substring(0, 8) + '...' : ''));
                    row.append($('<td>').append($('<span class="badge ' + badge + '">').text(statusText)));
                    row.append($('<td>').text(t.expiresAt || ''));
                    tbody.append(row);
                });
            }
        });
    }

    // Only fetch profile data when on the profile page
    if ($('#profile').length) {
        loadProfile();
    }

    $('#Login').click(function () {
        var basicInfo = JSON.stringify({
            email: $('#email').val(),
            password: $('#password').val()
        });
        $.ajax({
            type: 'POST',
            url: '/auth/login',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: basicInfo,
            success: function (data) {
                localStorage.token = data.token;
                localStorage.refreshToken = data.refreshToken;
                window.location.href = '/user/profile';
            },
            error: function (xhr) {
                showFeedback('Đăng nhập thất bại: ' + (xhr.responseJSON && xhr.responseJSON.detail ? xhr.responseJSON.detail : xhr.status), 'danger');
            }
        });
    });

    $('#Signup').click(function () {
        var payload = JSON.stringify({
            fullName: $('#regFullName').val(),
            email: $('#regEmail').val(),
            password: $('#regPassword').val()
        });
        $.ajax({
            type: 'POST',
            url: '/auth/signup',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: payload,
            success: function () {
                showFeedback('Tạo tài khoản thành công. Bạn có thể đăng nhập ngay.', 'success');
                $('#email').val($('#regEmail').val());
                $('#password').val($('#regPassword').val());
            },
            error: function (xhr) {
                showFeedback('Đăng ký thất bại: ' + (xhr.responseJSON && xhr.responseJSON.detail ? xhr.responseJSON.detail : xhr.status), 'danger');
            }
        });
    });

    $('#RefreshToken').click(function () {
        if (!localStorage.refreshToken) {
            showFeedback('Không tìm thấy refresh token.', 'danger');
            return;
        }
        $.ajax({
            type: 'POST',
            url: '/auth/refresh',
            dataType: 'json',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: localStorage.refreshToken }),
            success: function (data) {
                localStorage.token = data.token;
                localStorage.refreshToken = data.refreshToken;
                showFeedback('Đã làm mới token và thu hồi refresh token cũ trong cơ sở dữ liệu.', 'success');
                loadTokens();
            },
            error: function (xhr) {
                showFeedback('Làm mới token thất bại: ' + (xhr.responseJSON && xhr.responseJSON.detail ? xhr.responseJSON.detail : xhr.status), 'danger');
            }
        });
    });

    $('#Logout').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/logout',
            contentType: 'application/json; charset=utf-8',
            data: JSON.stringify({ refreshToken: localStorage.refreshToken || '' }),
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });

    $('#RevokeAll').click(function () {
        $.ajax({
            type: 'POST',
            url: '/auth/revoke-all',
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            complete: function () {
                localStorage.clear();
                window.location.href = '/login';
            }
        });
    });
});
