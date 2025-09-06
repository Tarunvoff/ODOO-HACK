from flask import Flask, request, jsonify, session
from flask_pymongo import PyMongo
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from bson import ObjectId
from datetime import datetime
import os
import re
from functools import wraps

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'
app.config['MONGO_URI'] = 'mongodb://localhost:27017/ecofinds'
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

mongo = PyMongo(app)

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Predefined categories for products
CATEGORIES = [
    'Electronics', 'Fashion', 'Home & Garden', 'Sports & Outdoors',
    'Books & Media', 'Toys & Games', 'Automotive', 'Health & Beauty',
    'Collectibles', 'Others'
]

# Helper function to check if user is logged in
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function

# Helper function to validate email
def is_valid_email(email):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

# Helper function to convert ObjectId to string
def serialize_doc(doc):
    if doc:
        doc['_id'] = str(doc['_id'])
        if 'created_at' in doc:
            doc['created_at'] = doc['created_at'].isoformat()
        if 'updated_at' in doc:
            doc['updated_at'] = doc['updated_at'].isoformat()
    return doc

# User Authentication Routes

@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        
        # Validate required fields
        if not data or not data.get('email') or not data.get('password') or not data.get('username'):
            return jsonify({'error': 'Email, password, and username are required'}), 400
        
        email = data.get('email').lower().strip()
        password = data.get('password')
        username = data.get('username').strip()
        
        # Validate email format
        if not is_valid_email(email):
            return jsonify({'error': 'Invalid email format'}), 400
        
        # Check if user already exists
        if mongo.db.users.find_one({'email': email}):
            return jsonify({'error': 'User with this email already exists'}), 400
        
        if mongo.db.users.find_one({'username': username}):
            return jsonify({'error': 'Username already taken'}), 400
        
        # Create new user
        user_data = {
            'email': email,
            'username': username,
            'password': generate_password_hash(password),
            'full_name': data.get('full_name', ''),
            'phone': data.get('phone', ''),
            'address': data.get('address', ''),
            'profile_image': data.get('profile_image', ''),
            'created_at': datetime.utcnow(),
            'updated_at': datetime.utcnow()
        }
        
        result = mongo.db.users.insert_one(user_data)
        
        # Create session
        session['user_id'] = str(result.inserted_id)
        session['username'] = username
        
        return jsonify({
            'message': 'User registered successfully',
            'user': {
                'id': str(result.inserted_id),
                'email': email,
                'username': username
            }
        }), 201
        
    except Exception as e:
        return jsonify({'error': 'Registration failed'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        
        if not data or not data.get('email') or not data.get('password'):
            return jsonify({'error': 'Email and password are required'}), 400
        
        email = data.get('email').lower().strip()
        password = data.get('password')
        
        # Find user
        user = mongo.db.users.find_one({'email': email})
        
        if not user or not check_password_hash(user['password'], password):
            return jsonify({'error': 'Invalid email or password'}), 401
        
        # Create session
        session['user_id'] = str(user['_id'])
        session['username'] = user['username']
        
        return jsonify({
            'message': 'Login successful',
            'user': {
                'id': str(user['_id']),
                'email': user['email'],
                'username': user['username']
            }
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Login failed'}), 500

@app.route('/api/logout', methods=['POST'])
@login_required
def logout():
    session.clear()
    return jsonify({'message': 'Logged out successfully'}), 200

# User Profile Routes

@app.route('/api/profile', methods=['GET'])
@login_required
def get_profile():
    try:
        user = mongo.db.users.find_one({'_id': ObjectId(session['user_id'])})
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Remove sensitive data
        user.pop('password', None)
        user = serialize_doc(user)
        
        return jsonify({'user': user}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch profile'}), 500

@app.route('/api/profile', methods=['PUT'])
@login_required
def update_profile():
    try:
        data = request.get_json()
        
        # Fields that can be updated
        allowed_fields = ['username', 'full_name', 'phone', 'address', 'profile_image']
        update_data = {k: v for k, v in data.items() if k in allowed_fields}
        
        if 'username' in update_data:
            # Check if username is already taken by another user
            existing_user = mongo.db.users.find_one({
                'username': update_data['username'],
                '_id': {'$ne': ObjectId(session['user_id'])}
            })
            if existing_user:
                return jsonify({'error': 'Username already taken'}), 400
        
        if update_data:
            update_data['updated_at'] = datetime.utcnow()
            mongo.db.users.update_one(
                {'_id': ObjectId(session['user_id'])},
                {'$set': update_data}
            )
        
        return jsonify({'message': 'Profile updated successfully'}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to update profile'}), 500

# Product Routes

@app.route('/api/products', methods=['POST'])
@login_required
def create_product():
    try:
        data = request.get_json()
        
        # Validate required fields
        required_fields = ['title', 'description', 'category', 'price']
        for field in required_fields:
            if not data.get(field):
                return jsonify({'error': f'{field.capitalize()} is required'}), 400
        
        # Validate category
        if data['category'] not in CATEGORIES:
            return jsonify({'error': 'Invalid category'}), 400
        
        # Validate price
        try:
            price = float(data['price'])
            if price < 0:
                return jsonify({'error': 'Price must be non-negative'}), 400
        except ValueError:
            return jsonify({'error': 'Invalid price format'}), 400
        
        product_data = {
            'title': data['title'].strip(),
            'description': data['description'].strip(),
            'category': data['category'],
            'price': price,
            'image_placeholder': data.get('image_placeholder', 'default-placeholder.jpg'),
            'seller_id': ObjectId(session['user_id']),
            'seller_username': session['username'],
            'status': 'available',  # available, sold, removed
            'created_at': datetime.utcnow(),
            'updated_at': datetime.utcnow()
        }
        
        result = mongo.db.products.insert_one(product_data)
        
        return jsonify({
            'message': 'Product created successfully',
            'product_id': str(result.inserted_id)
        }), 201
        
    except Exception as e:
        return jsonify({'error': 'Failed to create product'}), 500

@app.route('/api/products', methods=['GET'])
def get_products():
    try:
        # Query parameters
        category = request.args.get('category')
        search = request.args.get('search')
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 20))
        
        # Build query
        query = {'status': 'available'}
        
        if category and category in CATEGORIES:
            query['category'] = category
        
        if search:
            query['$or'] = [
                {'title': {'$regex': search, '$options': 'i'}},
                {'description': {'$regex': search, '$options': 'i'}}
            ]
        
        # Execute query with pagination
        skip = (page - 1) * per_page
        products = list(mongo.db.products.find(query)
                       .sort('created_at', -1)
                       .skip(skip)
                       .limit(per_page))
        
        # Serialize products
        products = [serialize_doc(product) for product in products]
        
        # Get total count for pagination
        total = mongo.db.products.count_documents(query)
        
        return jsonify({
            'products': products,
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total': total,
                'pages': (total + per_page - 1) // per_page
            }
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch products'}), 500

@app.route('/api/products/<product_id>', methods=['GET'])
def get_product(product_id):
    try:
        product = mongo.db.products.find_one({'_id': ObjectId(product_id)})
        if not product:
            return jsonify({'error': 'Product not found'}), 404
        
        product = serialize_doc(product)
        return jsonify({'product': product}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch product'}), 500

@app.route('/api/products/<product_id>', methods=['PUT'])
@login_required
def update_product(product_id):
    try:
        data = request.get_json()
        
        # Check if product exists and belongs to user
        product = mongo.db.products.find_one({
            '_id': ObjectId(product_id),
            'seller_id': ObjectId(session['user_id'])
        })
        
        if not product:
            return jsonify({'error': 'Product not found or unauthorized'}), 404
        
        # Fields that can be updated
        allowed_fields = ['title', 'description', 'category', 'price', 'image_placeholder']
        update_data = {}
        
        for field in allowed_fields:
            if field in data:
                if field == 'category' and data[field] not in CATEGORIES:
                    return jsonify({'error': 'Invalid category'}), 400
                
                if field == 'price':
                    try:
                        price = float(data[field])
                        if price < 0:
                            return jsonify({'error': 'Price must be non-negative'}), 400
                        update_data[field] = price
                    except ValueError:
                        return jsonify({'error': 'Invalid price format'}), 400
                else:
                    update_data[field] = data[field]
        
        if update_data:
            update_data['updated_at'] = datetime.utcnow()
            mongo.db.products.update_one(
                {'_id': ObjectId(product_id)},
                {'$set': update_data}
            )
        
        return jsonify({'message': 'Product updated successfully'}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to update product'}), 500

@app.route('/api/products/<product_id>', methods=['DELETE'])
@login_required
def delete_product(product_id):
    try:
        # Check if product exists and belongs to user
        result = mongo.db.products.delete_one({
            '_id': ObjectId(product_id),
            'seller_id': ObjectId(session['user_id'])
        })
        
        if result.deleted_count == 0:
            return jsonify({'error': 'Product not found or unauthorized'}), 404
        
        return jsonify({'message': 'Product deleted successfully'}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to delete product'}), 500

@app.route('/api/my-listings', methods=['GET'])
@login_required
def get_my_listings():
    try:
        products = list(mongo.db.products.find({
            'seller_id': ObjectId(session['user_id'])
        }).sort('created_at', -1))
        
        products = [serialize_doc(product) for product in products]
        
        return jsonify({'products': products}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch listings'}), 500

# Cart Routes

@app.route('/api/cart', methods=['POST'])
@login_required
def add_to_cart():
    try:
        data = request.get_json()
        product_id = data.get('product_id')
        
        if not product_id:
            return jsonify({'error': 'Product ID is required'}), 400
        
        # Check if product exists and is available
        product = mongo.db.products.find_one({
            '_id': ObjectId(product_id),
            'status': 'available'
        })
        
        if not product:
            return jsonify({'error': 'Product not found or not available'}), 404
        
        # Check if user is trying to add their own product
        if str(product['seller_id']) == session['user_id']:
            return jsonify({'error': 'Cannot add your own product to cart'}), 400
        
        # Check if already in cart
        existing_item = mongo.db.cart_items.find_one({
            'user_id': ObjectId(session['user_id']),
            'product_id': ObjectId(product_id)
        })
        
        if existing_item:
            return jsonify({'error': 'Product already in cart'}), 400
        
        # Add to cart
        cart_item = {
            'user_id': ObjectId(session['user_id']),
            'product_id': ObjectId(product_id),
            'added_at': datetime.utcnow()
        }
        
        mongo.db.cart_items.insert_one(cart_item)
        
        return jsonify({'message': 'Product added to cart successfully'}), 201
        
    except Exception as e:
        return jsonify({'error': 'Failed to add product to cart'}), 500

@app.route('/api/cart', methods=['GET'])
@login_required
def get_cart():
    try:
        # Get cart items with product details
        pipeline = [
            {'$match': {'user_id': ObjectId(session['user_id'])}},
            {
                '$lookup': {
                    'from': 'products',
                    'localField': 'product_id',
                    'foreignField': '_id',
                    'as': 'product'
                }
            },
            {'$unwind': '$product'},
            {'$match': {'product.status': 'available'}},
            {'$sort': {'added_at': -1}}
        ]
        
        cart_items = list(mongo.db.cart_items.aggregate(pipeline))
        
        # Serialize cart items
        for item in cart_items:
            item['_id'] = str(item['_id'])
            item['product'] = serialize_doc(item['product'])
            item['added_at'] = item['added_at'].isoformat()
        
        return jsonify({'cart_items': cart_items}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch cart'}), 500

@app.route('/api/cart/<product_id>', methods=['DELETE'])
@login_required
def remove_from_cart(product_id):
    try:
        result = mongo.db.cart_items.delete_one({
            'user_id': ObjectId(session['user_id']),
            'product_id': ObjectId(product_id)
        })
        
        if result.deleted_count == 0:
            return jsonify({'error': 'Item not found in cart'}), 404
        
        return jsonify({'message': 'Item removed from cart successfully'}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to remove item from cart'}), 500

# Purchase Routes

@app.route('/api/purchase', methods=['POST'])
@login_required
def make_purchase():
    try:
        data = request.get_json()
        product_ids = data.get('product_ids', [])
        
        if not product_ids:
            return jsonify({'error': 'No products specified for purchase'}), 400
        
        purchased_products = []
        total_amount = 0
        
        for product_id in product_ids:
            # Check if product exists and is available
            product = mongo.db.products.find_one({
                '_id': ObjectId(product_id),
                'status': 'available'
            })
            
            if not product:
                continue
            
            # Check if user is trying to buy their own product
            if str(product['seller_id']) == session['user_id']:
                continue
            
            # Create purchase record
            purchase = {
                'buyer_id': ObjectId(session['user_id']),
                'seller_id': product['seller_id'],
                'product_id': ObjectId(product_id),
                'product_title': product['title'],
                'product_price': product['price'],
                'purchase_date': datetime.utcnow(),
                'status': 'completed'
            }
            
            mongo.db.purchases.insert_one(purchase)
            
            # Update product status to sold
            mongo.db.products.update_one(
                {'_id': ObjectId(product_id)},
                {'$set': {'status': 'sold', 'updated_at': datetime.utcnow()}}
            )
            
            # Remove from cart if it exists
            mongo.db.cart_items.delete_one({
                'user_id': ObjectId(session['user_id']),
                'product_id': ObjectId(product_id)
            })
            
            purchased_products.append(product['title'])
            total_amount += product['price']
        
        if not purchased_products:
            return jsonify({'error': 'No valid products to purchase'}), 400
        
        return jsonify({
            'message': f'Successfully purchased {len(purchased_products)} item(s)',
            'products': purchased_products,
            'total_amount': total_amount
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to complete purchase'}), 500

@app.route('/api/purchases', methods=['GET'])
@login_required
def get_purchase_history():
    try:
        purchases = list(mongo.db.purchases.find({
            'buyer_id': ObjectId(session['user_id'])
        }).sort('purchase_date', -1))
        
        # Serialize purchases
        for purchase in purchases:
            purchase = serialize_doc(purchase)
            purchase['purchase_date'] = purchase['purchase_date'].isoformat() if 'purchase_date' in purchase else None
        
        return jsonify({'purchases': purchases}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch purchase history'}), 500

# Utility Routes

@app.route('/api/categories', methods=['GET'])
def get_categories():
    return jsonify({'categories': CATEGORIES}), 200

@app.route('/api/stats', methods=['GET'])
@login_required
def get_user_stats():
    try:
        user_id = ObjectId(session['user_id'])
        
        # Get statistics
        total_listings = mongo.db.products.count_documents({'seller_id': user_id})
        active_listings = mongo.db.products.count_documents({
            'seller_id': user_id,
            'status': 'available'
        })
        sold_items = mongo.db.products.count_documents({
            'seller_id': user_id,
            'status': 'sold'
        })
        total_purchases = mongo.db.purchases.count_documents({'buyer_id': user_id})
        cart_items = mongo.db.cart_items.count_documents({'user_id': user_id})
        
        return jsonify({
            'stats': {
                'total_listings': total_listings,
                'active_listings': active_listings,
                'sold_items': sold_items,
                'total_purchases': total_purchases,
                'cart_items': cart_items
            }
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch statistics'}), 500

# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)