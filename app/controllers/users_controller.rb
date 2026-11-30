# CWE-89: SQL Injection - Users Controller

class UsersController < ApplicationController
  # VULNERABLE: Search with SQL injection
  def vulnerable_search
    search_term = params[:q]
    # Attacker can inject: ' OR '1'='1 --
    @users = User.find_by_sql("SELECT * FROM users WHERE name LIKE '%#{search_term}%'")
    render :index
  end

  # VULNERABLE: Filter by status with injection
  def vulnerable_filter
    status = params[:status]
    # Attacker payload: active' OR '1'='1' --
    @users = User.find_by_sql("SELECT * FROM users WHERE status = '#{status}'")
    render :index
  end

  # VULNERABLE: Sorting with injection
  def vulnerable_sort
    sort_column = params[:sort]
    # Attacker can inject: id; DROP TABLE users; --
    @users = User.find_by_sql("SELECT * FROM users ORDER BY #{sort_column}")
    render :index
  end

  # FIXED: Search with parameterized query
  def safe_search
    search_term = params[:q]
    # Using parameterized queries prevents injection
    @users = User.where("name LIKE ?", "%#{search_term}%")
    render :index
  end

  # FIXED: Filter by status with parameter binding
  def safe_filter
    status = params[:status]
    # Validate status against allowed values
    allowed_statuses = ['active', 'inactive', 'pending']

    if status.in?(allowed_statuses)
      @users = User.where(status: status)
    else
      @users = []
    end
    render :index
  end

  # FIXED: Sorting with whitelisted columns
  def safe_sort
    sort_column = params[:sort]
    sort_direction = params[:direction] || 'asc'

    # Whitelist allowed columns
    allowed_columns = ['id', 'name', 'email', 'created_at']
    allowed_directions = ['asc', 'desc']

    if sort_column.in?(allowed_columns) && sort_direction.in?(allowed_directions)
      @users = User.order("#{sort_column} #{sort_direction}")
    else
      @users = User.order('created_at DESC')
    end
    render :index
  end

  # FIXED: Advanced safe search with multiple conditions
  def safe_advanced_search
    name = params[:name]
    email = params[:email]
    status = params[:status]

    @users = User.all

    @users = @users.where("name LIKE ?", "%#{name}%") if name.present?
    @users = @users.where("email LIKE ?", "%#{email}%") if email.present?
    @users = @users.where(status: status) if status.in?(['active', 'inactive'])

    render :index
  end

  # VULNERABLE: Direct concatenation for login
  def vulnerable_login
    email = params[:email]
    password = params[:password]
    # CRITICAL: Attacker can bypass with: ' OR '1'='1' --
    user = User.find_by_sql("SELECT * FROM users WHERE email = '#{email}' AND password = '#{password}'").first
    if user
      session[:user_id] = user.id
      redirect_to root_path
    else
      render :login, alert: 'Invalid credentials'
    end
  end

  # FIXED: Secure login using find_by
  def safe_login
    email = params[:email]
    password = params[:password]

    user = User.find_by(email: email)
    if user && user.valid_password?(password)
      session[:user_id] = user.id
      redirect_to root_path
    else
      render :login, alert: 'Invalid credentials'
    end
  end
end
