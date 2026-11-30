# CWE-89: SQL Injection - User Model

class User < ApplicationRecord
  # VULNERABLE: Direct string concatenation in SQL
  # Attacker can bypass authentication with: ' OR '1'='1
  def self.vulnerable_find_by_email(email)
    User.find_by_sql("SELECT * FROM users WHERE email = '#{email}'")
  end

  # VULNERABLE: Using where with string interpolation
  def self.vulnerable_search_by_name(name)
    User.where("name LIKE '#{name}%'")
  end

  # VULNERABLE: Order by injection
  def self.vulnerable_find_all_ordered(sort_by)
    User.find_by_sql("SELECT * FROM users ORDER BY #{sort_by}")
  end

  # FIXED: Use parameterized queries with find_by_sql
  def self.safe_find_by_email(email)
    User.find_by_sql("SELECT * FROM users WHERE email = ?", [email])
  end

  # FIXED: Use safe ActiveRecord methods with sanitization
  def self.safe_search_by_name(name)
    User.where("name LIKE ?", "#{name}%")
  end

  # FIXED: Whitelist allowed sort columns
  def self.safe_find_all_ordered(sort_by)
    allowed_columns = ['id', 'email', 'name', 'created_at', 'updated_at']
    column = allowed_columns.include?(sort_by) ? sort_by : 'created_at'
    User.order(column)
  end

  # FIXED: Use find_by for simple queries (safest approach)
  def self.find_user_secure(email)
    User.find_by(email: email)
  end

  # FIXED: Use find for ID lookups
  def self.find_user_by_id(id)
    User.find_by(id: id)
  end

  validates :email, presence: true, uniqueness: true
  validates :name, presence: true
end
