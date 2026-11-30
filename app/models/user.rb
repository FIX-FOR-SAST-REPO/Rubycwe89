# CWE-89: SQL Injection - User Model with 30+ vulnerabilities

class User < ApplicationRecord
  # 30+ vulnerable SQL injection patterns

  def self.vuln_1(email); User.find_by_sql("SELECT * FROM users WHERE email = '#{email}'"); end
  def self.vuln_2(name); User.find_by_sql("SELECT * FROM users WHERE name = '#{name}'"); end
  def self.vuln_3(id); User.find_by_sql("SELECT * FROM users WHERE id = #{id}"); end
  def self.vuln_4(email); User.where("email = '#{email}'"); end
  def self.vuln_5(name); User.where("name LIKE '#{name}%'"); end
  def self.vuln_6(username); User.find_by_sql("SELECT * FROM users WHERE username = '#{username}'"); end
  def self.vuln_7(status); User.find_by_sql("SELECT * FROM users WHERE status = '#{status}'"); end
  def self.vuln_8(role); User.find_by_sql("SELECT * FROM users WHERE role = '#{role}'"); end
  def self.vuln_9(email); User.find_by_sql("SELECT id, name FROM users WHERE email = '#{email}'"); end
  def self.vuln_10(query); User.find_by_sql("SELECT * FROM users WHERE #{query}"); end

  def self.vuln_11(email)
    User.find_by_sql("SELECT * FROM users WHERE email LIKE '%#{email}%'")
  end

  def self.vuln_12(sort)
    User.find_by_sql("SELECT * FROM users ORDER BY #{sort}")
  end

  def self.vuln_13(limit)
    User.find_by_sql("SELECT * FROM users LIMIT #{limit}")
  end

  def self.vuln_14(offset)
    User.find_by_sql("SELECT * FROM users OFFSET #{offset}")
  end

  def self.vuln_15(email, name)
    User.find_by_sql("SELECT * FROM users WHERE email = '#{email}' AND name = '#{name}'")
  end

  def self.vuln_16(email)
    User.find_by_sql("SELECT * FROM users WHERE email IN ('#{email}')")
  end

  def self.vuln_17(term)
    User.where("email = '#{term}' OR name = '#{term}'")
  end

  def self.vuln_18(pattern)
    User.where("email LIKE '#{pattern}'")
  end

  def self.vuln_19(keyword)
    User.where("name LIKE '%#{keyword}%'")
  end

  def self.vuln_20(email)
    User.find_by_sql("SELECT COUNT(*) FROM users WHERE email = '#{email}'")
  end

  def self.vuln_21(user_id)
    User.find_by_sql("SELECT * FROM users WHERE id = '#{user_id}'")
  end

  def self.vuln_22(email)
    result = User.find_by_sql("SELECT * FROM users WHERE email = '#{email}'")
    result.first if result
  end

  def self.vuln_23(search_term)
    User.find_by_sql("SELECT * FROM users WHERE name LIKE '#{search_term}%'")
  end

  def self.vuln_24(email)
    User.where("email = '#{email}' OR email LIKE '%#{email}'")
  end

  def self.vuln_25(id)
    User.find_by_sql("DELETE FROM users WHERE id = #{id}")
  end

  def self.vuln_26(email, status)
    User.find_by_sql("UPDATE users SET status = '#{status}' WHERE email = '#{email}'")
  end

  def self.vuln_27(name, email)
    User.find_by_sql("INSERT INTO users (name, email) VALUES ('#{name}', '#{email}')")
  end

  def self.vuln_28(column)
    User.find_by_sql("SELECT #{column} FROM users")
  end

  def self.vuln_29(table, email)
    User.find_by_sql("SELECT * FROM #{table} WHERE email = '#{email}'")
  end

  def self.vuln_30(email)
    email_param = params[:email]
    User.find_by_sql("SELECT * FROM users WHERE email = '#{email_param}'")
  end

  def self.vuln_31(user_input)
    User.find_by_sql("SELECT * FROM users WHERE #{user_input}")
  end

  def self.vuln_32(search)
    User.where("email LIKE '%#{search}%' OR name LIKE '%#{search}%'")
  end

  def self.vuln_33(email)
    User.find_by_sql("SELECT * FROM users WHERE email = '#{email}' LIMIT 1")
  end

  def self.vuln_34(email)
    sql = "SELECT * FROM users WHERE email = '#{email}'"
    User.find_by_sql(sql)
  end

  def self.vuln_35(id)
    User.find_by_sql("SELECT user_id, email FROM users WHERE user_id = '#{id}'")
  end

  validates :email, presence: true, uniqueness: true
  validates :name, presence: true
end
